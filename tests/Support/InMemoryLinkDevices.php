<?php

declare(strict_types=1);

namespace Fellowship\Tests\Support;

use Fellowship\Devices\DeviceChange;
use Fellowship\Devices\LinkDevice;
use Fellowship\Devices\LinkDevices;
use Fellowship\Firebase\FirebaseUnavailable;

/** Handsets in a list. Set {@see $down} and every call fails as Firebase being out would. */
final class InMemoryLinkDevices implements LinkDevices
{
    /** @var array<string, LinkDevice> */
    public array $rows = [];

    public bool $down = false;

    /** @var list<array{limit: int, offset: int}> */
    public array $asked = [];

    /** @var list<DeviceChange> Newest first, as Firestore answers. */
    public array $changes = [];

    /** Set to fail only the history, leaving the device list readable. */
    public bool $historyDown = false;

    /** @var list<array{memberId: int|null, limit: int}> */
    public array $historyAsked = [];

    public function add(
        string $id = 'd_abc',
        int $memberId = 7,
        string $label = 'Pixel 6a',
        bool $hasPushToken = true,
        bool $keyFault = false,
        bool $revoked = false,
    ): void {
        $this->rows[$id] = new LinkDevice(
            $id,
            $memberId,
            'android',
            $label,
            $hasPushToken,
            $keyFault,
            $revoked,
            1788000000,
            1788000050,
            $revoked ? 1788000100 : 0,
        );
    }

    public function page(int $limit, int $offset): array
    {
        $this->check();
        $this->asked[] = ['limit' => $limit, 'offset' => $offset];

        return array_slice(array_values($this->rows), $offset, $limit);
    }

    public function find(string $id): ?LinkDevice
    {
        $this->check();

        return $this->rows[$id] ?? null;
    }

    public function findMany(array $ids): array
    {
        $this->check();

        return array_intersect_key($this->rows, array_flip($ids));
    }

    public function history(int $memberId, int $limit): array
    {
        $this->checkHistory();
        $this->historyAsked[] = ['memberId' => $memberId, 'limit' => $limit];

        return array_slice(
            array_values(array_filter($this->changes, static fn(DeviceChange $c): bool => $c->memberId === $memberId)),
            0,
            $limit,
        );
    }

    public function recentChanges(int $limit): array
    {
        $this->checkHistory();
        $this->historyAsked[] = ['memberId' => null, 'limit' => $limit];

        return array_slice($this->changes, 0, $limit);
    }

    /** Add a change older than every one already added. */
    public function change(
        string $kind = 'enrol',
        int $memberId = 7,
        string $deviceId = 'd_abc',
        string $actor = 'member',
        ?string $signInProvider = 'google.com',
        ?bool $keyProved = null,
        string $platform = 'android',
        string $previousLabel = '',
    ): void {
        $this->changes[] = new DeviceChange(
            $memberId,
            $deviceId,
            $kind,
            $actor,
            $signInProvider,
            $platform,
            1788000000 - 60 * count($this->changes),
            $keyProved,
            $previousLabel === '' ? '' : 'ios',
            $previousLabel,
        );
    }

    public function revoke(string $id): void
    {
        $this->check();

        $device = $this->rows[$id];
        $this->rows[$id] = new LinkDevice(
            $id,
            $device->memberId,
            $device->platform,
            $device->label,
            false,
            $device->keyFault,
            true,
            $device->createdAt,
            $device->lastSeenAt,
            1788000100,
        );
    }

    public function remove(string $id): void
    {
        $this->check();

        unset($this->rows[$id]);
    }

    private function checkHistory(): void
    {
        $this->check();

        if ($this->historyDown) {
            throw new FirebaseUnavailable('Firestore could not be reached.');
        }
    }

    private function check(): void
    {
        if ($this->down) {
            throw new FirebaseUnavailable('Firestore could not be reached.');
        }
    }
}
