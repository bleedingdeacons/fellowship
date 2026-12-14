<?php

declare(strict_types=1);

namespace Fellowship\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The names of Fellowship's scheduled events.
 *
 * On their own because deactivating has to clear them whether or not Unity is
 * there, and the classes that schedule them cannot be loaded without it.
 */
final class ScheduledHooks
{
    /** The old messages table's daily purge, no longer scheduled. Cleared on load and on deactivation. */
    public const PURGE_MESSAGES = 'fellowship_purge_messages';
    public const MEMBER_WATCH = 'fellowship_member_watch';
    public const COPY_FUNCTIONS_LOG = 'fellowship_copy_functions_log';
}
