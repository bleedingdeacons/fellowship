<?php

declare(strict_types=1);

/*
 * Fellowship logs through Scribe, so it works with any logger or none. The channel
 * each class writes to is what the log is searched by, so it stays the same.
 */

// No covers(): this checks how the classes are put together, not code they run.

it('logs through Scribe on its own channel', function (string $class, string $channel) {
    expect(class_uses($class))->toContain(\Scribe\HasLogger::class);

    $logChannel = new ReflectionMethod($class, 'logChannel');

    expect($logChannel->invoke(null))->toBe($channel);
})->with([
    'AudienceProviders' => [\Fellowship\Auth\AudienceProviders::class, 'fellowship'],
    'FirebaseCustomTokenMinter' => [\Fellowship\Auth\FirebaseCustomTokenMinter::class, 'fellowship'],
    'Schema' => [\Fellowship\Core\Schema::class, 'fellowship'],
    'FirebaseDevices' => [\Fellowship\Devices\FirebaseDevices::class, 'fellowship'],
    'AdminFunctions' => [\Fellowship\Firebase\AdminFunctions::class, 'fellowship'],
    'AttestationSigner' => [\Fellowship\Firebase\AttestationSigner::class, 'fellowship'],
    'FirestoreClient' => [\Fellowship\Firebase\FirestoreClient::class, 'fellowship'],
    'GoogleTokens' => [\Fellowship\Firebase\GoogleTokens::class, 'fellowship'],
    'MessageApi' => [\Fellowship\Messaging\MessageApi::class, 'fellowship'],
    'Plugin' => [\Fellowship\Plugin::class, 'fellowship'],
    'AttestationController' => [\Fellowship\Rest\AttestationController::class, 'fellowship'],
    'DeviceAuthController' => [\Fellowship\Rest\DeviceAuthController::class, 'fellowship'],
    'FirebaseIdentityController' => [\Fellowship\Rest\FirebaseIdentityController::class, 'fellowship'],
    'FunctionsLog' => [\Fellowship\Sync\FunctionsLog::class, 'fellowship-functions'],
    'MemberWatch' => [\Fellowship\Sync\MemberWatch::class, 'fellowship'],
    'RetentionSync' => [\Fellowship\Sync\RetentionSync::class, 'fellowship'],
]);
