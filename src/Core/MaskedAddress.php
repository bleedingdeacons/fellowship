<?php

declare(strict_types=1);

namespace Fellowship\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * An email address as it goes into the log: enough for an administrator to see which
 * account was offered, most often a Google address other than the one the intergroup
 * holds, without the log becoming a list of who tried.
 */
final class MaskedAddress
{
    /** `member@example.org` becomes `m***@example.org`. */
    public static function of(string $address): string
    {
        $address = trim($address);
        $at      = strrpos($address, '@');

        if ($address === '' || $at === false || $at === 0) {
            return $address === '' ? '' : '***';
        }

        return mb_substr($address, 0, 1) . '***' . substr($address, $at);
    }

    /** The same, for every address in some text. */
    public static function within(string $text): string
    {
        return (string) preg_replace_callback(
            '/[\w.+%-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+/i',
            static fn(array $match): string => self::of($match[0]),
            $text,
        );
    }
}
