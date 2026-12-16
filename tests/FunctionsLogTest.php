<?php

declare(strict_types=1);

namespace Fellowship\Tests;

use BleedingDeacons\WpMocks\Doubles\FakeWpHttp;
use BleedingDeacons\WpMocks\WpState;
use Fellowship\Admin\SettingsPage;
use Fellowship\Core\MaskedAddress;
use Fellowship\Core\Settings;
use Fellowship\Firebase\CloudLogging;
use Fellowship\Firebase\GoogleTokens;
use Fellowship\Push\ServiceAccount;
use Fellowship\Sync\FunctionsLog;
use Scribe\LoggerRegistry;
use WP_Error;

use function Brain\Monkey\Functions\when;

/**
 * The Cloud Functions' log, copied into Sentinel's.
 *
 * Google is faked at the HTTP layer. What matters is that everything is copied,
 * nothing twice, and that a phone's internet address and a member's email stay behind.
 */

covers(FunctionsLog::class, CloudLogging::class, MaskedAddress::class);

beforeEach(function () {
    FakeWpHttp::reset();
    WpState::reset();

    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    if ($key === false) {
        $this->markTestSkipped('OpenSSL could not generate a keypair. Set OPENSSL_CONF.');
    }

    $pem = '';
    openssl_pkey_export($key, $pem);
    $this->account = ServiceAccount::fromJson((string) json_encode([
        'project_id'   => 'fellowship-510917',
        'client_email' => 'fellowship-site@fellowship-510917.iam.gserviceaccount.com',
        'private_key'  => $pem,
    ]));

    $this->settings = new Settings();
    $this->settings->setCopiesFunctionsLog(true);
    $this->log = new FunctionsLog(
        $this->settings,
        new CloudLogging(static fn(): ?ServiceAccount => test()->account, new GoogleTokens()),
    );

    FakeWpHttp::pushResponse(200, '{"access_token":"google-access-token"}');
});

// ── What is copied ───────────────────────────────────────────────

test('an entry is copied with its severity, its source and its time', function () {
    $at = gmdate('Y-m-d\TH:i:s', time() - 30) . '.060477Z';
    functionsLogAnswer([functionsLogEntry('1', [
        'severity'    => 'WARNING',
        'timestamp'   => $at,
        'jsonPayload' => ['message' => 'A phone was refused', 'reason' => 'fellowship_bad_id_token'],
        'labels'      => ['execution_id' => 'abc123'],
    ])]);

    $this->log->copy();

    expect(functionsLogWritten())->toBe([['warning', 'enrol: A phone was refused', [
        'source'    => 'enrol',
        'log'       => 'stderr',
        'logged'    => $at,
        'execution' => 'abc123',
        'details'   => '{"reason":"fellowship_bad_id_token"}',
    ]]]);
});

test('nothing is read from Google while no logger is attached', function () {
    functionsLogAnswer([functionsLogEntry('1', ['textPayload' => 'Kept for later.'])]);
    $attached = new \ReflectionProperty(LoggerRegistry::class, 'bound');
    $logger = $attached->getValue();
    LoggerRegistry::clear();

    try {
        $this->log->copy();
    } finally {
        $attached->setValue(null, $logger);
    }

    // Not marked as copied either, so it is still there to copy later.
    expect(get_option('fellowship_functions_log'))->toBeFalse();

    $this->log->copy();

    expect(functionsLogWritten()[0][1])->toBe('enrol: Kept for later.');
});

test('every severity has its own level', function (string $severity, string $level) {
    functionsLogAnswer([functionsLogEntry('1', ['severity' => $severity])]);

    $this->log->copy();

    expect(functionsLogWritten()[0][0])->toBe($level);
})->with([
    ['EMERGENCY', 'emergency'],
    ['ALERT', 'alert'],
    ['CRITICAL', 'critical'],
    ['ERROR', 'error'],
    ['WARNING', 'warning'],
    ['NOTICE', 'notice'],
    ['INFO', 'info'],
    ['DEBUG', 'debug'],
    ['DEFAULT', 'info'],
    ['', 'info'],
]);

test('plain text is copied as it is', function () {
    functionsLogAnswer([functionsLogEntry('1', ['textPayload' => 'Starting new instance.'])]);

    $this->log->copy();

    expect(functionsLogWritten()[0][1])->toBe('enrol: Starting new instance.');
});

test('a request says how it went, and not who made it', function () {
    functionsLogAnswer([functionsLogEntry('1', ['httpRequest' => [
        'requestMethod' => 'POST',
        'status'        => 401,
        'latency'       => '0.063594386s',
        'remoteIp'      => '203.0.113.9',
        'userAgent'     => 'Link/1.58.0',
    ]])]);

    $this->log->copy();

    expect(functionsLogWritten()[0][1])->toBe('enrol: POST answered 401 in 0.06s');
    expect((string) json_encode(functionsLogWritten()))->not->toContain('203.0.113.9');
});

test('an email address is masked wherever it is', function () {
    functionsLogAnswer([functionsLogEntry('1', ['jsonPayload' => [
        'message' => 'No user for dave@example.org.',
        'error'   => 'dave@example.org not found',
    ]])]);

    $this->log->copy();

    expect(functionsLogWritten()[0][1])->toBe('enrol: No user for d***@example.org.');
    expect((string) json_encode(functionsLogWritten()))->not->toContain('dave@');
});

test('an entry with nothing in it is still copied', function () {
    functionsLogAnswer([['insertId' => '1', 'timestamp' => gmdate('c')]]);

    $this->log->copy();

    expect(functionsLogWritten()[0][1])->toBe('unknown: (no message)');
});

// ── Asking Google ────────────────────────────────────────────────

test('only the Functions\' log view is read, as the site account', function () {
    functionsLogAnswer([]);

    $this->log->copy();

    $asked = functionsLogAsked(1);
    expect($asked['resourceNames'])->toBe([
        'projects/fellowship-510917/locations/global/buckets/_Default/views/fellowship-functions',
    ]);
    expect($asked['orderBy'])->toBe('timestamp asc');
    expect(FakeWpHttp::sentArgs(1)['headers']['Authorization'])->toBe('Bearer google-access-token');
});

test('the first poll goes back an hour', function () {
    functionsLogAnswer([]);

    $this->log->copy();

    expect(functionsLogAskedSince(1))->toEqualWithDelta(time() - 3600, 5);
});

test('every page is read', function () {
    functionsLogAnswer([functionsLogEntry('1')], next: 'page-2');
    functionsLogAnswer([functionsLogEntry('2')]);

    $this->log->copy();

    expect(functionsLogAsked(2)['pageToken'])->toBe('page-2');
    expect(functionsLogWritten())->toHaveCount(2);
});

// ── Carrying on ──────────────────────────────────────────────────

test('nothing is copied twice, though each poll looks back over the last', function () {
    $entry = functionsLogEntry('1');
    functionsLogAnswer([$entry]);
    functionsLogAnswer([$entry, functionsLogEntry('2')]);

    $this->log->copy();
    $this->log->copy();

    expect(functionsLogWritten())->toHaveCount(2);
    expect(functionsLogAskedSince(2))->toBe(strtotime($entry['timestamp']) - 120);
});

test('a poll with too much to read carries on from where it stopped', function () {
    $at = time() - 600;
    for ($page = 1; $page <= 5; $page++) {
        functionsLogAnswer([functionsLogEntry((string) $page, ['timestamp' => gmdate('c', $at)])], next: 'more');
    }
    functionsLogAnswer([functionsLogEntry('5', ['timestamp' => gmdate('c', $at)]), functionsLogEntry('6')]);

    $this->log->copy();
    expect(functionsLogWritten())->toHaveCount(5);

    $this->log->copy();
    expect(functionsLogAskedSince(6))->toBe($at);
    expect(functionsLogWritten())->toHaveCount(6);
});

test('a poll never goes back more than a day', function () {
    update_option('fellowship_functions_log', ['since' => time() - 10 * 86400, 'seen' => []]);
    functionsLogAnswer([]);

    $this->log->copy();

    expect(functionsLogAskedSince(1))->toEqualWithDelta(time() - 86400, 5);
});

test('a failure is logged once, and what was missed is copied afterwards', function () {
    FakeWpHttp::pushResponse(403, '{"error":{"code":403}}');
    FakeWpHttp::push(new WP_Error('http_request_failed', 'Timed out'));
    functionsLogAnswer([functionsLogEntry('1')]);

    $this->log->copy();
    $this->log->copy();

    expect(functionsLogWritten())->toBe([
        ['warning', 'The Functions\' log could not be read', ['error' => 'Cloud Logging answered 403.']],
    ]);

    $this->log->copy();

    expect(functionsLogWritten())->toHaveCount(2);
    expect(functionsLogAskedSince(3))->toBe(functionsLogAskedSince(1));
});

test('no access token is a failure too', function () {
    FakeWpHttp::reset();

    $this->log->copy();

    expect(functionsLogWritten()[0][2])->toBe(['error' => 'No Google access token could be had.']);
});

// ── Turning it on and off ────────────────────────────────────────

test('nothing is read when it is off, or there is no service account', function (bool $on) {
    $this->settings->setCopiesFunctionsLog($on);
    if ($on) {
        $this->account = null;
    }

    $this->log->copy();

    expect(FakeWpHttp::callCount())->toBe(0);
})->with(['off' => [false], 'no service account' => [true]]);

test('it is off until it is turned on', function () {
    WpState::reset();

    expect((new Settings())->copiesFunctionsLog())->toBeFalse();
});

test('saving the settings starts it and stops it', function () {
    when('submit_button')->justReturn(null);
    $page = new SettingsPage($this->settings, null, $this->log);

    $_POST = ['copy_functions_log' => '1'];
    $page->saveFromRequest();
    expect(wp_next_scheduled(FunctionsLog::CRON_HOOK))->not->toBeFalse();
    expect(captureOutput(fn() => $page->render()))->toContain('copy_functions_log');

    $_POST = [];
    $page->saveFromRequest();
    expect(wp_next_scheduled(FunctionsLog::CRON_HOOK))->toBeFalse();
});

test('an admin page view puts the schedule right, and no other does', function (bool $admin) {
    WpState::$isAdmin = $admin;

    $this->log->register();

    expect(wp_next_scheduled(FunctionsLog::CRON_HOOK) !== false)->toBe($admin);
})->with([[true], [false]]);

test('WordPress is given the five minutes, beside its own', function () {
    $schedules = $this->log->addSchedule(['daily' => ['interval' => 86400, 'display' => 'Daily']]);

    expect(array_keys($schedules))->toBe(['daily', 'fellowship_five_minutes']);
    expect($schedules['fellowship_five_minutes']['interval'])->toBe(300);
});

// ── Fixtures ─────────────────────────────────────────────────────

/**
 * @param array<string, mixed> $fields
 *
 * @return array<string, mixed>
 */
function functionsLogEntry(string $id, array $fields = []): array
{
    return $fields + [
        'insertId'  => $id,
        'logName'   => 'projects/fellowship-510917/logs/run.googleapis.com%2Fstderr',
        'resource'  => ['type' => 'cloud_run_revision', 'labels' => ['service_name' => 'enrol']],
        'severity'  => 'INFO',
        'timestamp' => gmdate('c', time() - 30),
    ];
}

/** @param list<array<string, mixed>> $entries */
function functionsLogAnswer(array $entries, string $next = ''): void
{
    $answer = $entries === [] ? [] : ['entries' => $entries];

    FakeWpHttp::pushResponse(200, (string) json_encode((object) ($next === '' ? $answer : $answer + ['nextPageToken' => $next])));
}

/** @return array<string, mixed> */
function functionsLogAsked(int $call): array
{
    expect(FakeWpHttp::sentUrl($call))->toBe('https://logging.googleapis.com/v2/entries:list');

    return json_decode((string) FakeWpHttp::sentArgs($call)['body'], true);
}

function functionsLogAskedSince(int $call): int
{
    preg_match('/^timestamp>="(.+)"$/', (string) functionsLogAsked($call)['filter'], $matches);

    return (int) strtotime($matches[1]);
}

/** @return list<array{string, string, array<string, mixed>}> The level, message and context of each. */
function functionsLogWritten(): array
{
    $written = array_filter(WpState::$logs, static fn(array $log): bool => $log[0] === 'fellowship-functions');

    return array_values(array_map(static fn(array $log): array => array_slice($log, 1), $written));
}
