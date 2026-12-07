<?php

declare(strict_types=1);

namespace Fellowship\Tests\Support;

use Fellowship\Firebase\FirebaseUnavailable;
use Fellowship\Messaging\MessageDelivery;
use Principle\Purpose;
use Principle\Testing\TestDevice;

/**
 * The far side of a send, as far as WordPress can tell.
 *
 * Refuses an audience naming nobody, as the real one does, because that refusal is
 * what stops a request naming nobody becoming a broadcast.
 */
final class RecordingDelivery implements MessageDelivery
{
    /** @var list<array{deviceId: string, kemPublicKey: string}> */
    public array $devices = [];

    /** @var list<array<string, mixed>> */
    public array $resolved = [];

    /** @var list<array{audience: array<string, mixed>, id: int, envelopes: list<array{deviceId: string, v: int, c: string, p: string}>}> */
    public array $delivered = [];

    /** @var list<FirebaseUnavailable> Thrown in turn by {@see deliver()}. */
    public array $deliverFailures = [];

    public ?FirebaseUnavailable $resolveFailure = null;

    public int $nextId = 1837075327412518;

    public function __construct()
    {
        $this->devices = [['deviceId' => 'd_sue', 'kemPublicKey' => self::publicKey()]];
    }

    public function resolve(array $audience): array
    {
        $this->resolved[] = $audience;

        if ($this->resolveFailure !== null) {
            throw $this->resolveFailure;
        }

        $named = ($audience['everyone'] ?? false) === true
            || ($audience['memberIds'] ?? []) !== []
            || ($audience['committees'] ?? []) !== []
            || ($audience['gsrs'] ?? false) === true;

        if (!$named) {
            throw new FirebaseUnavailable('Refused.', 'fellowship_no_audience', 'Choose who this message is for.');
        }

        return ['id' => $this->nextId++, 'members' => count($this->devices), 'devices' => $this->devices];
    }

    public function deliver(array $audience, int $id, array $envelopes): int
    {
        if ($this->deliverFailures !== []) {
            throw array_shift($this->deliverFailures);
        }

        $this->delivered[] = ['audience' => $audience, 'id' => $id, 'envelopes' => $envelopes];

        return count($envelopes);
    }

    /** A real key, as a handset presents it. */
    public static function publicKey(): string
    {
        return self::device()->publicKey()->toBase64();
    }

    /**
     * Open an envelope as the handset holding {@see publicKey()} would.
     *
     * @param array<string, mixed> $envelope
     *
     * @return array<string, mixed>
     */
    public static function open(array $envelope): array
    {
        return (array) json_decode((string) self::device()->open($envelope, Purpose::LINK_MESSAGE), true);
    }

    private static function device(): TestDevice
    {
        static $device = null;

        return $device ??= TestDevice::generate();
    }

    /** A service account's, in PEM. */
    public static function privateKey(): string
    {
        static $pem = null;

        if ($pem === null) {
            $resource = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            openssl_pkey_export($resource, $pem);
        }

        return (string) $pem;
    }
}
