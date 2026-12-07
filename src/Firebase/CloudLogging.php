<?php

declare(strict_types=1);

namespace Fellowship\Firebase;

if (!defined('ABSPATH')) {
    exit;
}

use Closure;
use Fellowship\Core\UserAgent;
use Fellowship\Push\ServiceAccount;

/**
 * Reads what the Cloud Functions log, from Google's Cloud Logging.
 *
 * <b>Through a log view,</b> `fellowship-functions`, which shows the Functions' own
 * logs and nothing else in the project. The site account may read that and no more.
 * firebase/README.md says how it is made.
 */
final class CloudLogging
{
    private const URL = 'https://logging.googleapis.com/v2/entries:list';

    private const VIEW = 'fellowship-functions';

    private const PAGE_SIZE = 200;

    private const TIMEOUT_SECONDS = 15;

    /** @var Closure(): ?ServiceAccount */
    private readonly Closure $account;

    /** @param callable(): ?ServiceAccount $account Read per call. */
    public function __construct(callable $account, private readonly GoogleTokens $tokens)
    {
        $this->account = Closure::fromCallable($account);
    }

    public function isConfigured(): bool
    {
        return ($this->account)() !== null;
    }

    /**
     * A page of what was logged at or after a time, oldest first.
     *
     * @return array{entries: list<array<string, mixed>>, next: string} `next` is the
     *                                                                  next page's token, or ''.
     *
     * @throws FirebaseUnavailable When it couldn't be asked, or refused.
     */
    public function entriesSince(int $time, string $page = ''): array
    {
        $account = ($this->account)();
        if ($account === null) {
            throw new FirebaseUnavailable('No service account is configured.');
        }

        $token = $this->tokens->accessToken($account, GoogleTokens::LOGGING_SCOPE);
        if ($token === '') {
            throw new FirebaseUnavailable('No Google access token could be had.');
        }

        $asked = [
            'resourceNames' => [
                'projects/' . $account->projectId . '/locations/global/buckets/_Default/views/' . self::VIEW,
            ],
            'filter'        => 'timestamp>="' . gmdate('Y-m-d\TH:i:s\Z', $time) . '"',
            'orderBy'       => 'timestamp asc',
            'pageSize'      => self::PAGE_SIZE,
        ];
        if ($page !== '') {
            $asked['pageToken'] = $page;
        }

        $response = wp_remote_post(self::URL, [
            'timeout'    => self::TIMEOUT_SECONDS,
            'user-agent' => UserAgent::plugin(),
            'headers'    => [
                'Authorization' => 'Bearer ' . $token,
                'Content-Type'  => 'application/json; charset=utf-8',
            ],
            'body'       => (string) wp_json_encode($asked),
        ]);

        if (is_wp_error($response)) {
            throw new FirebaseUnavailable('Cloud Logging could not be reached: ' . $response->get_error_message());
        }

        $status = (int) wp_remote_retrieve_response_code($response);
        $answer = json_decode((string) wp_remote_retrieve_body($response), true);
        if ($status !== 200 || !is_array($answer)) {
            throw new FirebaseUnavailable('Cloud Logging answered ' . $status . '.');
        }

        $entries = is_array($answer['entries'] ?? null) ? $answer['entries'] : [];
        $next = $answer['nextPageToken'] ?? '';

        return [
            'entries' => array_values(array_filter($entries, is_array(...))),
            'next'    => is_string($next) ? $next : '',
        ];
    }
}
