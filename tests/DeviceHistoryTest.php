<?php

declare(strict_types=1);

namespace Fellowship\Tests;

use function Brain\Monkey\Functions\when;
use BleedingDeacons\WpMocks\Doubles\FakeWpHttp;
use BleedingDeacons\WpMocks\WpState;
use Fellowship\Admin\DevicesPage;
use Fellowship\Auth\PasswordAuthenticator;
use Fellowship\Auth\PasswordPolicy;
use Fellowship\Auth\PasswordResetMailer;
use Fellowship\Devices\MemberGate;
use Fellowship\Firebase\AdminFunctions;
use Fellowship\Firebase\FirebaseUnavailable;
use Fellowship\Firebase\FirestoreClient;
use Fellowship\Firebase\FirestoreLinkDevices;
use Fellowship\Firebase\GoogleTokens;
use Fellowship\Push\ServiceAccount;
use Fellowship\Tests\Support\InMemoryLinkDevices;
use Fellowship\Tests\Support\RecordingDelivery;
use Scrutiny\Testing\Doubles\SpyAuditLogger;
use Unity\Testing\Doubles\InMemoryMemberRepository;
use Unity\Testing\Doubles\InMemoryPasswordCredentialRepository;
use Unity\Testing\Doubles\MemberStub;
use WP_Error;

/**
 * Each member's device history, on the Devices screen.
 *
 * <b>What matters is that it stands out.</b> The history exists because a
 * compromised site could enrol a phone as any member, so the tests pin the
 * three things that should catch an eye: a change made by the site, an
 * enrolment with a sign-in the member hadn't used, and a takeover without
 * the old key. And that Firebase being out is said, never shown as a quiet
 * history.
 */

covers(DevicesPage::class, FirestoreClient::class, FirestoreLinkDevices::class);

beforeEach(function () {
    $_GET = [];
    $_POST = [];
    FakeWpHttp::reset();
    // Also forgets the cached Google access token, so each test answers for it.
    WpState::reset();

    when('admin_url')->alias(static fn(string $p = ''): string => 'https://example.org/wp-admin/' . $p);
    when('get_current_user_id')->justReturn(3);
    when('submit_button')->justReturn(null);
    when('paginate_links')->justReturn('');

    $this->linkDevices = new InMemoryLinkDevices();
    $this->members = new InMemoryMemberRepository([
        new MemberStub(id: 7, anonymousName: 'Dave P', personalEmail: 'dave@example.org'),
        new MemberStub(id: 8, anonymousName: 'Sue <b>M</b>', personalEmail: 'sue@example.org'),
    ]);

    $this->account = ServiceAccount::fromJson((string) json_encode([
        'project_id'   => 'fellowship-510917',
        'client_email' => 'functions@fellowship-510917.iam.gserviceaccount.com',
        'private_key'  => RecordingDelivery::privateKey(),
    ]));
    $this->firestore = new FirestoreClient(fn() => test()->account, new GoogleTokens());
});

// ── Reading the history from Firestore ───────────────────────────

test('a member\'s history asks for their entries only, newest first', function () {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(200, (string) json_encode([['readTime' => '2026-11-28T00:00:00Z']]));

    deviceHistoryFirestore()->history(7, 50);

    expect(FakeWpHttp::sentUrl(1))->toBe('https://firestore.googleapis.com/v1/projects/fellowship-510917/databases/(default)/documents:runQuery');

    $query = json_decode((string) FakeWpHttp::sentArgs(1)['body'], true)['structuredQuery'];

    expect($query['from'])->toBe([['collectionId' => 'deviceEvents']]);
    expect($query['where'])->toBe(['fieldFilter' => [
        'field' => ['fieldPath' => 'memberId'],
        'op'    => 'EQUAL',
        'value' => ['integerValue' => '7'],
    ]]);
    // The composite index is memberId then at descending, so this order and no other.
    expect($query['orderBy'])->toBe([['field' => ['fieldPath' => 'at'], 'direction' => 'DESCENDING']]);
    expect($query['limit'])->toBe(50);
    expect($query)->not->toHaveKey('offset');
});

test('recent changes are every member\'s, newest first', function () {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(200, '[]');

    expect(deviceHistoryFirestore()->recentChanges(20))->toBe([]);

    $query = json_decode((string) FakeWpHttp::sentArgs(1)['body'], true)['structuredQuery'];

    expect($query['from'])->toBe([['collectionId' => 'deviceEvents']]);
    expect($query)->not->toHaveKey('where');
    expect($query['orderBy'])->toBe([['field' => ['fieldPath' => 'at'], 'direction' => 'DESCENDING']]);
    expect($query['limit'])->toBe(20);
});

test('an entry is read whole, the phone it replaced included', function () {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(200, (string) json_encode([
        ['document' => [
            'name'   => 'projects/fellowship-510917/databases/(default)/documents/deviceEvents/e1',
            'fields' => [
                'memberId'       => ['integerValue' => '7'],
                'deviceId'       => ['stringValue' => 'd_4b8f5e99aa572587'],
                'kind'           => ['stringValue' => 'takeOver'],
                'actor'          => ['stringValue' => 'member'],
                'signInProvider' => ['stringValue' => 'apple.com'],
                'platform'       => ['stringValue' => 'ios'],
                'at'             => ['timestampValue' => '2026-11-28T22:24:08.551Z'],
                'keyProved'      => ['booleanValue' => false],
                'previous'       => ['mapValue' => ['fields' => [
                    'platform' => ['stringValue' => 'android'],
                    'label'    => ['stringValue' => 'Galaxy S24+'],
                ]]],
            ],
        ]],
    ]));

    $change = deviceHistoryFirestore()->history(7, 50)[0];

    expect($change->memberId)->toBe(7);
    expect($change->deviceId)->toBe('d_4b8f5e99aa572587');
    expect($change->kind)->toBe('takeOver');
    expect($change->actor)->toBe('member');
    expect($change->signInProvider)->toBe('apple.com');
    expect($change->platform)->toBe('ios');
    expect($change->at)->toBe(strtotime('2026-11-28T22:24:08Z'));
    expect($change->keyProved)->toBeFalse();
    expect($change->previousPlatform)->toBe('android');
    expect($change->previousLabel)->toBe('Galaxy S24+');

    $fields = array_column(json_decode((string) FakeWpHttp::sentArgs(1)['body'], true)['structuredQuery']['select']['fields'], 'fieldPath');

    expect($fields)->toContain('previous', 'keyProved', 'signInProvider');
});

test('a site\'s entry has no sign-in, and a missing key proof is not a no', function () {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(200, (string) json_encode([
        ['document' => [
            'name'   => 'x/deviceEvents/e2',
            'fields' => [
                'memberId'       => ['integerValue' => '8'],
                'deviceId'       => ['stringValue' => 'd_abc'],
                'kind'           => ['stringValue' => 'adminRevoke'],
                'actor'          => ['stringValue' => 'site'],
                'signInProvider' => ['nullValue' => null],
                'platform'       => ['nullValue' => null],
            ],
        ]],
    ]));

    $change = deviceHistoryFirestore()->recentChanges(20)[0];

    expect($change->memberId)->toBe(8);
    expect($change->signInProvider)->toBeNull();
    expect($change->platform)->toBe('');
    expect($change->keyProved)->toBeNull();
    expect($change->at)->toBe(0);
});

test('Firestore refusing the history is unavailable, never an empty history', function (string $which) {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(403, '{}');

    $which === 'member' ? test()->firestore->memberEvents(7, 50) : test()->firestore->recentEvents(20);
})->with(['member', 'recent'])->throws(FirebaseUnavailable::class);

test('Firestore out of reach is unavailable, never an empty history', function (string $which) {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::push(new WP_Error('http_request_failed', 'cURL error 28'));

    $which === 'member' ? test()->firestore->memberEvents(7, 50) : test()->firestore->recentEvents(20);
})->with(['member', 'recent'])->throws(FirebaseUnavailable::class);

test('no service account is unavailable, never an empty history', function (string $which) {
    $this->account = null;

    $which === 'member' ? test()->firestore->memberEvents(7, 50) : test()->firestore->recentEvents(20);
})->with(['member', 'recent'])->throws(FirebaseUnavailable::class);

test('the phones in a history are read in one request, and a removed one is left out', function () {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(200, (string) json_encode([
        ['found' => [
            'name'   => 'projects/fellowship-510917/databases/(default)/documents/devices/d_abc',
            'fields' => ['memberId' => ['integerValue' => '7'], 'label' => ['stringValue' => 'Pixel 6a'], 'status' => ['stringValue' => 'live']],
        ], 'readTime' => '2026-11-28T00:00:00Z'],
        ['missing' => 'projects/fellowship-510917/databases/(default)/documents/devices/d_gone', 'readTime' => '2026-11-28T00:00:00Z'],
    ]));

    $devices = deviceHistoryFirestore()->findMany(['d_abc', 'd_gone', 'd_abc']);

    expect(array_keys($devices))->toBe(['d_abc']);
    expect($devices['d_abc']->label)->toBe('Pixel 6a');

    expect(FakeWpHttp::sentUrl(1))->toEndWith('/documents:batchGet');

    $body = json_decode((string) FakeWpHttp::sentArgs(1)['body'], true);

    expect($body['documents'])->toBe([
        'projects/fellowship-510917/databases/(default)/documents/devices/d_abc',
        'projects/fellowship-510917/databases/(default)/documents/devices/d_gone',
    ]);
    expect($body['mask']['fieldPaths'])->not->toContain('publicKey');
});

test('no phones to look up asks Firestore nothing', function () {
    expect(deviceHistoryFirestore()->findMany([]))->toBe([]);
    expect(FakeWpHttp::callCount())->toBe(0);
});

test('Firestore refusing the phones is unavailable', function () {
    FakeWpHttp::pushResponse(200, '{"access_token":"t"}');
    FakeWpHttp::pushResponse(403, '{}');

    deviceHistoryFirestore()->findMany(['d_abc']);
})->throws(FirebaseUnavailable::class);

// ── The screen ───────────────────────────────────────────────────

test('recent changes sit above the device list', function () {
    $this->linkDevices->add();
    $this->linkDevices->change('enrol');

    $markup = deviceHistoryRender();

    expect($markup)->toContain('Recent device changes');
    expect(strpos($markup, 'Recent device changes'))->toBeLessThan((int) strpos($markup, 'Push'));
    expect($this->linkDevices->historyAsked)->toBe([['memberId' => null, 'limit' => 20]]);
});

test('recent changes are shown even when no phone is enrolled any more', function () {
    $this->linkDevices->change('adminRemove', actor: 'site', signInProvider: null);

    $markup = deviceHistoryRender();

    expect($markup)->toContain('Removed');
    expect($markup)->toContain('No handsets have been enrolled yet.');
});

test('each member in the device list links to their history', function () {
    $this->linkDevices->add();

    expect(deviceHistoryRender())->toContain(
        '<a href="https://example.org/wp-admin/admin.php?page=fellowship-devices&#038;member=7">Dave P</a>',
    );
});

test('a member\'s history is shown on its own, with the words for each change', function () {
    $this->linkDevices->add();
    $this->linkDevices->change('signOut', actor: 'device', signInProvider: 'custom');
    $this->linkDevices->change('replaceKey', signInProvider: 'custom');
    $this->linkDevices->change('enrol', signInProvider: 'google.com');
    $this->linkDevices->change('enrol', memberId: 8);
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->toContain('Device history: Dave P');
    expect($markup)->toContain('Phone added', 'Key replaced', 'Signed out', 'the member', 'the phone', 'Google', 'password');
    expect($markup)->toContain('Pixel 6a');
    expect($markup)->not->toContain('Recent device changes');
    expect($this->linkDevices->historyAsked)->toBe([['memberId' => 7, 'limit' => 50]]);
    // Member 8's entry is not member 7's history.
    expect(substr_count($markup, 'Phone added'))->toBe(1);
});

test('a phone signing itself out is not said to have used a password', function () {
    $this->linkDevices->change('signOut', actor: 'device', signInProvider: 'custom');
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->not->toContain('password');
});

test('an empty history says so rather than rendering an empty table', function () {
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->toContain('No device changes are recorded for this member.');
    expect($markup)->not->toContain('<table');
});

test('a change made by the site stands out', function () {
    $this->linkDevices->change('adminRevoke', actor: 'site', signInProvider: null);
    $this->linkDevices->change('enrol');
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->toContain('an admin');
    expect(substr_count($markup, 'Made by an admin, not the member'))->toBe(1);
});

test('an enrolment with a sign-in the member had not used stands out', function () {
    // Newest first: password, then Google twice before it.
    $this->linkDevices->change('enrol', deviceId: 'd_3', signInProvider: 'custom');
    $this->linkDevices->change('enrol', deviceId: 'd_2', signInProvider: 'google.com');
    $this->linkDevices->change('enrol', deviceId: 'd_1', signInProvider: 'google.com');
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    // Only the password one: the first Google has nothing before it to compare
    // with, and the second Google had been used already.
    expect(substr_count($markup, 'Sign-in not used before'))->toBe(1);
    expect($markup)->toContain('Sign-in not used before: password');
});

test('another member\'s sign-ins do not count as this member\'s', function () {
    $this->linkDevices->change('enrol', memberId: 8, signInProvider: 'apple.com');
    $this->linkDevices->change('enrol', memberId: 7, signInProvider: 'google.com');
    $this->linkDevices->change('enrol', memberId: 8, signInProvider: 'google.com');

    $markup = deviceHistoryRender();

    expect($markup)->toContain('Sign-in not used before: Apple');
    expect(substr_count($markup, 'Sign-in not used before'))->toBe(1);
});

test('a takeover without the old key stands out, and one with it does not', function () {
    $this->linkDevices->change('takeOver', deviceId: 'd_2', keyProved: false, previousLabel: 'Old phone');
    $this->linkDevices->change('takeOver', deviceId: 'd_1', keyProved: true);
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->toContain('Key proved');
    expect($markup)->toContain('<td>No</td>', '<td>Yes</td>');
    expect(substr_count($markup, 'Taken over without the old key'))->toBe(1);
    expect($markup)->toContain('was Old phone ios');
});

test('a removed phone is shown by its platform and the start of its id', function () {
    $this->linkDevices->change('adminRemove', deviceId: 'd_4b8f5e99aa572587', actor: 'site', signInProvider: null, platform: 'ios');
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->toContain('ios <code>d_4b8f5e99</code>');
    expect($markup)->toContain('removed');
    expect($markup)->not->toContain('d_4b8f5e99aa572587');
});

test('everything a history shows is escaped', function () {
    $this->linkDevices->add('d_abc', 8, '<script>alert(1)</script>');
    $this->linkDevices->change('<img src=x>', memberId: 8, previousLabel: '<i>old</i>');
    $this->linkDevices->change('takeOver', memberId: 8, previousLabel: '<i>old</i>', signInProvider: '<b>idp</b>');

    $markup = deviceHistoryRender();

    expect($markup)->not->toContain('<script>', '<img', '<i>', '<b>');
    expect($markup)->toContain('&lt;script&gt;', '&lt;img src=x&gt;', '&lt;i&gt;old&lt;/i&gt;', 'Sue &lt;b&gt;M&lt;/b&gt;', '&lt;b&gt;idp&lt;/b&gt;');
});

test('a member that is not a positive whole number shows the ordinary screen', function (mixed $member) {
    $_GET['member'] = $member;

    $markup = deviceHistoryRender();

    expect($markup)->toContain('Recent device changes');
    expect($markup)->not->toContain('Device history:');
})->with(['7abc', '-1', '0', [['7']]]);

test('Firebase out says the history cannot be shown, never that there is none', function () {
    $this->linkDevices->historyDown = true;
    $_GET['member'] = '7';

    $markup = deviceHistoryRender();

    expect($markup)->toContain('notice-error', 'Firebase could not be reached');
    expect($markup)->not->toContain('No device changes');
});

test('recent changes out of reach still leaves the device list', function () {
    $this->linkDevices->add();
    $this->linkDevices->historyDown = true;

    $markup = deviceHistoryRender();

    expect($markup)->toContain('notice-error', 'Firebase could not be reached');
    expect($markup)->toContain('Pixel 6a');
});

test('the screen says the site shows the history and Link\'s notice does not depend on it', function () {
    $_GET['member'] = '7';

    expect(deviceHistoryRender())->toContain('a site that had been broken into could hide entries');
});

test('a member\'s history renders nothing without the view capability', function () {
    WpState::$userCan = false;
    $this->linkDevices->change('enrol');
    $_GET['member'] = '7';

    expect(deviceHistoryRender())->toBe('');
    expect($this->linkDevices->historyAsked)->toBe([]);
});

// ── Fixtures ─────────────────────────────────────────────────────

function deviceHistoryFirestore(): FirestoreLinkDevices
{
    return new FirestoreLinkDevices(test()->firestore, new AdminFunctions(fn() => test()->account, new GoogleTokens()));
}

function deviceHistoryRender(): string
{
    $gate = new MemberGate(test()->members);

    $page = new DevicesPage(
        test()->linkDevices,
        test()->members,
        new SpyAuditLogger(),
        new PasswordAuthenticator(new InMemoryPasswordCredentialRepository(), $gate, new PasswordResetMailer(), new PasswordPolicy()),
        $gate,
    );

    return captureOutput(fn() => $page->render());
}
