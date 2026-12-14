<?php

declare(strict_types=1);

namespace Fellowship\Sync;

if (!defined('ABSPATH')) {
    exit;
}

use Fellowship\Core\MaskedAddress;
use Fellowship\Core\ScheduledHooks;
use Fellowship\Core\Settings;
use Fellowship\Firebase\CloudLogging;
use Fellowship\Firebase\FirebaseUnavailable;
use Unity\Logger\HasLogger;

/**
 * Copies everything the Cloud Functions log into Sentinel's log, on the
 * `fellowship-functions` channel, so there is one place to look.
 *
 * Each entry keeps its severity. Its source, the Function it came from, starts the
 * message, and is in the context with the time Google recorded, because Sentinel's
 * own time is when it was copied.
 *
 * <b>Phones' internet addresses aren't copied,</b> and email addresses are masked:
 * Sentinel's log is read by more people than Google's.
 */
final class FunctionsLog
{
    use HasLogger;

    public const CRON_HOOK = ScheduledHooks::COPY_FUNCTIONS_LOG;

    private const SCHEDULE = 'fellowship_five_minutes';

    /** How far the copying has got, and what it has already copied from around there. */
    private const OPTION = 'fellowship_functions_log';

    /** An entry can reach Google's log late, so each poll looks this far back again. */
    private const OVERLAP_SECONDS = 120;

    /** How far back the first poll goes. */
    private const FIRST_SECONDS = HOUR_IN_SECONDS;

    /** Anything older is let go, so a long outage isn't followed by a flood. */
    private const OLDEST_SECONDS = DAY_IN_SECONDS;

    /** At most this many pages a poll. The next one carries on from there. */
    private const MAX_PAGES = 5;

    private const MESSAGE_MAX_LENGTH = 1000;

    protected static function logChannel(): string
    {
        return 'fellowship-functions';
    }

    public function __construct(
        private readonly Settings $settings,
        private readonly CloudLogging $logging,
    ) {
    }

    public function register(): void
    {
        add_filter('cron_schedules', [$this, 'addSchedule']);
        add_action(self::CRON_HOOK, [$this, 'copy']);

        // Only here, because the settings aren't autoloaded and a page view shouldn't
        // pay to read them.
        if (is_admin()) {
            $this->schedule();
        }
    }

    /**
     * @param mixed $schedules WordPress's, by name.
     *
     * @return array<mixed>
     */
    public function addSchedule(mixed $schedules): array
    {
        $schedules = is_array($schedules) ? $schedules : [];
        $schedules[self::SCHEDULE] = ['interval' => 5 * MINUTE_IN_SECONDS, 'display' => 'Every five minutes'];

        return $schedules;
    }

    /** Start or stop polling, to match the setting. */
    public function schedule(): void
    {
        $scheduled = wp_next_scheduled(self::CRON_HOOK) !== false;

        if ($this->settings->copiesFunctionsLog() && !$scheduled) {
            wp_schedule_event(time(), self::SCHEDULE, self::CRON_HOOK);
        } elseif (!$this->settings->copiesFunctionsLog() && $scheduled) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
        }
    }

    public function copy(): void
    {
        // Without Sentinel there is nowhere to copy to, so wait for it.
        if (!$this->settings->copiesFunctionsLog() || !$this->logging->isConfigured() || self::log() === null) {
            return;
        }

        $state = get_option(self::OPTION, []);
        $state = is_array($state) ? $state : [];
        $since = max((int) ($state['since'] ?? time() - self::FIRST_SECONDS), time() - self::OLDEST_SECONDS);
        /** @var array<string, int> $seen When each entry already copied was logged, by its id. */
        $seen = is_array($state['seen'] ?? null) ? $state['seen'] : [];

        $newest = $since;
        $page = '';
        $failed = false;

        try {
            for ($read = 0; $read === 0 || ($page !== '' && $read < self::MAX_PAGES); $read++) {
                ['entries' => $entries, 'next' => $page] = $this->logging->entriesSince($since, $page);

                foreach ($entries as $entry) {
                    $id = self::text($entry, 'insertId');
                    $at = (int) strtotime(self::text($entry, 'timestamp'));
                    $newest = max($newest, $at);

                    if (!isset($seen[$id])) {
                        $seen[$id] = $at;
                        self::write($entry);
                    }
                }
            }
        } catch (FirebaseUnavailable $e) {
            $failed = true;

            // Once, not every five minutes until it is put right.
            if (empty($state['failed'])) {
                self::logWarning('The Functions\' log could not be read', ['error' => $e->getMessage()]);
            }
        }

        // With more to read, going back over the overlap might never get past it.
        $from = $page !== '' && !$failed ? max($newest, $since + 1) : max($since, $newest - self::OVERLAP_SECONDS);

        update_option(self::OPTION, [
            'since'  => $from,
            'seen'   => array_filter($seen, static fn(int $at): bool => $at >= $from),
            'failed' => $failed,
        ], false);
    }

    /** @param array<string, mixed> $entry */
    private static function write(array $entry): void
    {
        $resource = is_array($entry['resource'] ?? null) ? $entry['resource'] : [];
        $labels = is_array($resource['labels'] ?? null) ? $resource['labels'] : [];
        $source = self::text($labels, 'service_name');
        $source = $source !== '' ? $source : 'unknown';

        $payload = is_array($entry['jsonPayload'] ?? null) ? $entry['jsonPayload'] : [];
        $request = is_array($entry['httpRequest'] ?? null) ? $entry['httpRequest'] : [];

        $said = self::text($payload, 'message');
        $said = $said !== '' ? $said : self::text($entry, 'textPayload');
        $said = $said !== '' ? $said : self::describe($request);
        unset($payload['message']);

        $context = [
            'source'    => $source,
            'log'       => basename(rawurldecode(self::text($entry, 'logName'))),
            'logged'    => self::text($entry, 'timestamp'),
            'execution' => is_array($entry['labels'] ?? null) ? self::text($entry['labels'], 'execution_id') : '',
            'details'   => $payload === [] ? '' : MaskedAddress::within((string) wp_json_encode($payload)),
        ];

        self::logAt(
            self::text($entry, 'severity'),
            mb_substr($source . ': ' . MaskedAddress::within($said), 0, self::MESSAGE_MAX_LENGTH),
            array_filter($context, static fn(string $value): bool => $value !== ''),
        );
    }

    /**
     * A request, which says nothing for itself. Not who made it.
     *
     * @param array<mixed> $request
     */
    private static function describe(array $request): string
    {
        if ($request === []) {
            return '(no message)';
        }

        return sprintf(
            '%s answered %d in %.2fs',
            self::text($request, 'requestMethod'),
            is_numeric($request['status'] ?? null) ? (int) $request['status'] : 0,
            (float) self::text($request, 'latency'),
        );
    }

    /** @param array<string, string> $context */
    private static function logAt(string $severity, string $message, array $context): void
    {
        match ($severity) {
            'EMERGENCY' => self::logEmergency($message, $context),
            'ALERT'     => self::logAlert($message, $context),
            'CRITICAL'  => self::logCritical($message, $context),
            'ERROR'     => self::logError($message, $context),
            'WARNING'   => self::logWarning($message, $context),
            'NOTICE'    => self::logNotice($message, $context),
            'DEBUG'     => self::logDebug($message, $context),
            // INFO, and DEFAULT, which is an entry with no severity of its own.
            default     => self::logInfo($message, $context),
        };
    }

    /** @param array<mixed> $from */
    private static function text(array $from, string $key): string
    {
        return is_string($from[$key] ?? null) ? $from[$key] : '';
    }
}
