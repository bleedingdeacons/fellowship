<?php

declare(strict_types=1);

/*
 * The object-cache functions the rate limit counts with, which wp-mocks does
 * not have. They work on the same store as its transients, as WordPress's do
 * when a site has an object cache. A test that wants a site without one sets
 * $GLOBALS['no_object_cache'], and the count then goes to $wpdb.
 */

use BleedingDeacons\WpMocks\WpState;

if (!function_exists('wp_using_ext_object_cache')) {
    function wp_using_ext_object_cache(?bool $using = null): bool
    {
        return !($GLOBALS['no_object_cache'] ?? false);
    }
}

if (!function_exists('wp_cache_add')) {
    function wp_cache_add(string $key, mixed $data, string $group = '', int $expire = 0): bool
    {
        if (array_key_exists($key, WpState::$transients)) {
            return false;
        }
        WpState::$transients[$key] = $data;
        return true;
    }
}

if (!function_exists('wp_cache_incr')) {
    function wp_cache_incr(string $key, int $offset = 1, string $group = ''): int|false
    {
        if (!array_key_exists($key, WpState::$transients)) {
            return false;
        }
        return WpState::$transients[$key] = (int) WpState::$transients[$key] + $offset;
    }
}
