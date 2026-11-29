<?php

declare(strict_types=1);

namespace Fellowship\Devices;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * One entry in a member's device history: a phone added, a key replaced, a phone
 * taken over, signed out, revoked or removed.
 *
 * The Functions write these in the same transaction as the change itself, and
 * nothing the site can do alters or deletes one. What the site *can* do is decline
 * to show them, which is why the member's own notice in Link exists as well.
 */
final class DeviceChange
{
    public const ACTOR_MEMBER = 'member';
    public const ACTOR_DEVICE = 'device';
    public const ACTOR_SITE = 'site';

    /**
     * @param string      $kind           enrol, replaceKey, takeOver, signOut, adminRevoke,
     *                                    adminRemove or adminRevokeMember.
     * @param string      $actor          member (a person's sign-in), device (the phone's own
     *                                    token) or site (an admin Function).
     * @param string|null $signInProvider google.com, apple.com, custom, or null for the site.
     * @param bool|null   $keyProved      Takeovers only: whether the old key signed for it.
     */
    public function __construct(
        public readonly int $memberId,
        public readonly string $deviceId,
        public readonly string $kind,
        public readonly string $actor,
        public readonly ?string $signInProvider,
        public readonly string $platform,
        public readonly int $at,
        public readonly ?bool $keyProved = null,
        public readonly string $previousPlatform = '',
        public readonly string $previousLabel = '',
    ) {
    }
}
