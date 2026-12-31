<?php

declare(strict_types=1);

namespace Fellowship\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * A fixed-window counter kept in transients.
 *
 * Guards the unauthenticated enrolment routes and the authenticated send
 * route. Not a security boundary on its own — a distributed caller gets
 * a fresh bucket per IP — but it is what stops one handset in a retry
 * loop from filling the message table.
 */
final class RateLimiter
{
    /** True when this call should be refused; counts the call otherwise. */
    public function overLimit(string $key, int $max, int $windowSeconds): bool
    {
        $windowSeconds = max(1, $windowSeconds);
        $window = (int) floor(time() / $windowSeconds);
        $bucket = 'fship_rl_' . md5($key . '|' . $window);

        // Once over the limit, a refusal costs one read and no write.
        if ((int) get_transient($bucket) >= $max) {
            return true;
        }

        // Keep the counter a little past the window so a burst straddling
        // the boundary is still counted.
        return $this->hit($bucket, $windowSeconds * 2) > $max;
    }

    /**
     * Add one to a counter and return the new count, in a single step.
     *
     * Reading a transient and writing it back loses counts: requests that
     * arrive together all read the same number. Here the object cache, or
     * without one the database, does the adding. It is still an ordinary
     * transient: get_transient() reads it, and WordPress clears it away.
     *
     * Returns 0, which refuses nobody, when the count could not be stored.
     */
    private function hit(string $bucket, int $ttl): int
    {
        if (wp_using_ext_object_cache()) {
            wp_cache_add($bucket, 0, 'transient', $ttl);
            return (int) wp_cache_incr($bucket, 1, 'transient');
        }

        global $wpdb;

        $option = '_transient_' . $bucket;
        $rows = $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '1', 'no')
            ON DUPLICATE KEY UPDATE option_value = LAST_INSERT_ID(option_value + 1)",
            $option
        ));

        // One row: this call created the counter. Two: it added to it.
        if ($rows === 1) {
            add_option('_transient_timeout_' . $bucket, (string) (time() + $ttl), '', false);
            return 1;
        }

        return $rows === false ? 0 : (int) $wpdb->insert_id;
    }

    public function clientIp(): string
    {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : 'unknown';
    }
}
