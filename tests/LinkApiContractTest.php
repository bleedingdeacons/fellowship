<?php

declare(strict_types=1);

namespace Fellowship\Tests;

use function Brain\Monkey\Functions\when;
use BleedingDeacons\WpMocks\Doubles\FakeWpHttp;
use BleedingDeacons\WpMocks\WpState;
use Fellowship\Auth\AudienceRegistry;
use Fellowship\Auth\DeviceCodeStore;
use Fellowship\Auth\FirebaseCustomTokenMinter;
use Fellowship\Auth\PasswordAuthenticator;
use Fellowship\Auth\PasswordPolicy;
use Fellowship\Auth\PasswordResetMailer;
use Fellowship\Auth\SignInTokens;
use Fellowship\Auth\StateStore;
use Fellowship\Core\RateLimiter;
use Fellowship\Core\Settings;
use Fellowship\Devices\FirebaseDevices;
use Fellowship\Devices\MemberGate;
use Fellowship\Directory\DirectoryPresenter;
use Fellowship\Firebase\AttestationSigner;
use Fellowship\Firebase\FirestoreClient;
use Fellowship\Firebase\GoogleTokens;
use Fellowship\Messaging\AudienceResolver;
use Fellowship\Messaging\MessageApi;
use Fellowship\Messaging\RecipientResolver;
use Fellowship\Push\ServiceAccount;
use Fellowship\Rest\AttestationController;
use Fellowship\Rest\DeviceAuthController;
use Fellowship\Rest\DirectoryController;
use Fellowship\Rest\FirebaseIdentityController;
use Fellowship\Tests\Support\MembersWithLink;
use Fellowship\Tests\Support\RecordingDelivery;
use Guardian\Firebase\FirebaseDeviceTokenVerifier;
use Guardian\Jwt\JwtVerifier;
use Guardian\ProviderRegistry;
use Scrutiny\Testing\Doubles\SpyAuditLogger;
use Unity\Testing\Doubles\CommitteeStub;
use Unity\Testing\Doubles\GroupStub;
use Unity\Testing\Doubles\InMemoryCommitteeRepository;
use Unity\Testing\Doubles\InMemoryGroupRepository;
use Unity\Testing\Doubles\InMemoryMemberRepository;
use Unity\Testing\Doubles\InMemoryPasswordCredentialRepository;
use Unity\Testing\Doubles\InMemoryPositionRepository;
use Unity\Testing\Doubles\MemberStub;
use Unity\Testing\Doubles\PositionStub;
use WP_Error;
use WP_REST_Request;

/*
 * What Link asks this site, and what it is answered, from the file both
 * repositories keep: firebase/fixtures/link-api.json.
 *
 * The site, the Functions and the phones are each updated on their own, so a
 * field renamed in one place is a phone that cannot sign in or send. Each
 * request goes through the registered routes as Link sends it, and the whole
 * answer is compared. The Functions' half of the file is held to it by
 * firebase/functions/test/linkApi.test.ts, and they are given the statements
 * and the password sign-in this checks the site makes.
 */

const LINK_API_PROJECT = 'fellowship-510917';

const LINK_API_PASSWORD = 'correct horse battery staple';

/** @return array<string, mixed> */
function linkApiFile(): array
{
    return json_decode(
        (string) file_get_contents(dirname(__DIR__) . '/firebase/fixtures/link-api.json'),
        true,
        flags: JSON_THROW_ON_ERROR,
    );
}

/** As JSON, where an empty list and an empty object differ. */
function linkApiJson(mixed $value): mixed
{
    return json_decode(json_encode($value, JSON_THROW_ON_ERROR), false, flags: JSON_THROW_ON_ERROR);
}

function linkApiBase64Url(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

/** @return array<string, mixed> A token's claims. */
function linkApiClaims(string $token): array
{
    return json_decode((string) base64_decode(strtr(explode('.', $token)[1], '-_', '+/')), true, flags: JSON_THROW_ON_ERROR);
}

/**
 * A token Firebase signed, with Google's key ready to be asked for.
 *
 * @param array<string, mixed> $claims
 */
function linkApiFirebaseToken(array $claims): string
{
    $rsa = openssl_pkey_get_details(test()->googleKey)['rsa'];
    FakeWpHttp::pushResponse(200, (string) json_encode(['keys' => [[
        'kty' => 'RSA',
        'alg' => 'RS256',
        'kid' => 'google-key',
        'n'   => linkApiBase64Url($rsa['n']),
        'e'   => linkApiBase64Url($rsa['e']),
    ]]]));

    $signed = linkApiBase64Url((string) json_encode(['alg' => 'RS256', 'kid' => 'google-key', 'typ' => 'JWT']))
        . '.' . linkApiBase64Url((string) json_encode($claims + [
            'iss'       => 'https://securetoken.google.com/' . LINK_API_PROJECT,
            'aud'       => LINK_API_PROJECT,
            'auth_time' => time() - 5,
            'iat'       => time(),
            'exp'       => time() + 3600,
        ]));
    openssl_sign($signed, $signature, test()->googleKey, OPENSSL_ALGO_SHA256);

    return $signed . '.' . linkApiBase64Url($signature);
}

beforeEach(function () {
    when('is_ssl')->justReturn(true);
    when('rest_url')->alias(static fn(string $path = ''): string => 'https://example.org/wp-json/' . $path);
    FakeWpHttp::reset();
    WpState::reset();
    $_SERVER['REMOTE_ADDR'] = '203.0.113.7';

    $newKey = static fn(): \OpenSSLAsymmetricKey|false => openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    $this->googleKey = $newKey();
    $siteKey = $newKey();
    if ($this->googleKey === false || $siteKey === false) {
        $this->markTestSkipped('OpenSSL could not generate a keypair. Set OPENSSL_CONF.');
    }
    openssl_pkey_export($siteKey, $pem);

    $account = static fn(): ?ServiceAccount => ServiceAccount::fromJson((string) json_encode([
        'project_id'     => LINK_API_PROJECT,
        'client_email'   => 'fellowship-site@' . LINK_API_PROJECT . '.iam.gserviceaccount.com',
        'private_key'    => $pem,
        'private_key_id' => 'site-key',
    ]));
    $project = static fn(): string => LINK_API_PROJECT;

    $this->members = new InMemoryMemberRepository([
        new MemberStub(id: 7, anonymousName: 'Dave P', intergroupPosition: 3, homeGroup: 88, personalEmail: 'dave@example.org'),
        new MemberStub(id: 8, anonymousName: 'Sue M', homeGroup: 88, personalEmail: 'sue@example.org'),
        new MemberStub(id: 10, anonymousName: 'Pat R', isGSR: true, personalEmail: 'pat@example.org'),
    ]);
    $committees = new InMemoryCommitteeRepository(
        [new CommitteeStub(id: 2, slug: 'literature', name: 'Literature', parentId: 1)],
        ['literature' => [7, 8]],
    );
    $this->settings = new Settings();
    $this->settings->setCommitteeSendFromApp(true);

    $audit = new SpyAuditLogger();
    $limiter = new RateLimiter();
    $gate = new MemberGate($this->members);
    $verifier = new JwtVerifier('Fellowship/test');
    $resolver = new RecipientResolver($this->members, $committees, $gate);
    $devices = new FirebaseDevices(
        new FirebaseDeviceTokenVerifier($verifier),
        $project,
        new FirestoreClient($account, new GoogleTokens()),
        $this->members,
        $gate,
    );

    $credentials = new InMemoryPasswordCredentialRepository();
    $credentials->seedPassword('dave@example.org', LINK_API_PASSWORD);
    $this->mailer = new PasswordResetMailer();
    $passwords = new PasswordAuthenticator($credentials, $gate, $this->mailer, new PasswordPolicy());

    (new AttestationController(
        new AttestationSigner($account),
        new SignInTokens($verifier, $project),
        $devices,
        $this->members,
        $gate,
        new AudienceResolver($resolver, $this->settings),
        $limiter,
        $audit,
    ))->registerRoutes();
    (new DirectoryController(
        new DirectoryPresenter(
            $this->members,
            $committees,
            $gate,
            new InMemoryGroupRepository([new GroupStub(id: 88, title: 'Tuesday Bristol')]),
            new InMemoryPositionRepository([new PositionStub(id: 3, longName: 'Literature Secretary')]),
            MembersWithLink::of(7, 8),
        ),
        $this->settings,
        $audit,
        $devices,
    ))->registerRoutes();
    (new FirebaseIdentityController($passwords, $gate, new FirebaseCustomTokenMinter($account), $limiter))->registerRoutes();
    (new DeviceAuthController(
        new ProviderRegistry(),
        new StateStore(),
        new DeviceCodeStore(),
        $gate,
        $limiter,
        $audit,
        $passwords,
        new AudienceRegistry(),
    ))->registerRoutes();

    $this->delivery = new RecordingDelivery();
    $this->messages = new MessageApi($this->delivery, $resolver, $audit);

    // What Dave signs in with, and what Firestore says of his phone.
    $this->signIn = [
        'sub'            => 'dave-signing-in',
        'email'          => 'dave@example.org',
        'email_verified' => true,
        'firebase'       => ['sign_in_provider' => 'google.com', 'identities' => []],
    ];
    $this->device = 'live';

    /**
     * Send a request as Link does, to the route WordPress would pick.
     *
     * @param array<string, mixed> $exchange
     * @return array{int, mixed}
     */
    $this->send = function (array $exchange): array {
        $path = linkApiFile()['site']['root'] . $exchange['path'];
        foreach (WpState::$restRoutes as $route) {
            if ('/wp-json/' . $route['namespace'] . $route['route'] !== $path || $route['args']['methods'] !== $exchange['method']) {
                continue;
            }

            $request = new WP_REST_Request();
            foreach ($exchange['body'] ?? [] as $name => $value) {
                $clean = $route['args']['args'][$name]['sanitize_callback'] ?? static fn(mixed $as): mixed => $as;
                $request->set_param($name, $clean($value));
            }
            foreach ($route['args']['args'] ?? [] as $name => $rule) {
                $this->assertTrue(
                    !($rule['required'] ?? false) || isset($exchange['body'][$name]),
                    "The site requires \"$name\" and Link does not send it",
                );
            }

            $bearer = match ($exchange['bearer'] ?? '') {
                '{sign_in}' => linkApiFirebaseToken($this->signIn),
                '{device_token}' => linkApiFirebaseToken([
                    'sub'      => 'd_dave',
                    'kind'     => 'device',
                    'memberId' => 7,
                    'firebase' => ['sign_in_provider' => 'custom', 'identities' => []],
                ]),
                '' => '',
            };
            if ($bearer !== '') {
                $request->set_header('authorization', 'Bearer ' . $bearer);
            }
            if (($exchange['bearer'] ?? '') === '{device_token}') {
                FakeWpHttp::pushResponse(200, '{"access_token":"google"}');
                FakeWpHttp::pushResponse(200, (string) json_encode(['name' => 'x', 'fields' => [
                    'status'           => ['stringValue' => $this->device],
                    'memberId'         => ['integerValue' => '7'],
                    'tokensValidAfter' => ['integerValue' => '0'],
                    'platform'         => ['stringValue' => 'android'],
                ]]));
            }

            $answer = $route['args']['callback']($request);

            // WordPress's own shape for a refusal.
            return $answer instanceof WP_Error
                ? [$answer->get_error_data()['status'], [
                    'code'    => $answer->get_error_code(),
                    'message' => $answer->get_error_message(),
                    'data'    => $answer->get_error_data(),
                ]]
                : [$answer->get_status(), $answer->get_data()];
        }

        $this->fail("The site has no route for {$exchange['method']} {$path}");
    };

    /** The code in the email a password link is sent in. */
    $this->emailedCode = function (): string {
        ($this->send)(linkApiFile()['site']['exchanges']['ask for a password link']);
        $this->mailer->flush();
        $this->assertSame(1, preg_match('~^([0-9A-Z]{4}(?:-[0-9A-Z]{4}){2})$~m', (string) WpState::$mail[0]['message'], $found));

        return $found[1];
    };

    /** What must be true before the request, by its name in the file. */
    $this->arrange = [
        'confirm somebody who is not a member'           => fn() => $this->signIn['email'] = 'stranger@example.org',
        'confirm a sign-in that is too old'              => fn() => $this->signIn['auth_time'] = time() - 600,
        'confirm a committee where that is switched off' => fn() => $this->settings->setCommitteeSendFromApp(false),
        'address book where committees are switched off' => fn() => $this->settings->setCommitteeSendFromApp(false),
        'confirm from a phone that was removed'          => fn() => $this->device = 'revoked',
        'address book for a phone that was removed'      => fn() => $this->device = 'revoked',
    ];
});

afterEach(function () {
    unset($_SERVER['REMOTE_ADDR']);
});

test('the site answers Link as the shared file says', function (string $name) {
    $exchange = linkApiFile()['site']['exchanges'][$name];
    ($this->arrange[$name] ?? static fn() => null)();
    if (($exchange['body']['token'] ?? '') === '{code}') {
        $exchange['body']['token'] = ($this->emailedCode)();
    }
    if ($name === 'set a password with a used link') {
        ($this->send)($exchange);
    }

    [$status, $answer] = ($this->send)($exchange);

    // What was made afresh is checked for itself, then given its name in the file.
    if (isset($answer['attestation'])) {
        $claims = linkApiClaims($answer['attestation']);
        expect($claims['exp'] - $claims['iat'])->toBe(300);
        unset($claims['iat'], $claims['exp']);
        $claims['sub'] = ['dave-signing-in' => '{sign_in_user}', 'd_dave' => '{device}'][$claims['sub']];
        expect($claims)->toBe(linkApiFile()['statements'][$name]);
        $answer['attestation'] = '{statement}';
    }
    if (isset($answer['token'])) {
        $claims = linkApiClaims($answer['token']);
        expect(['uid' => $claims['uid'], 'claims' => $claims['claims']])->toBe(linkApiFile()['member_sign_in']);
        $answer['token'] = '{password_token}';
    }

    expect($status)->toBe($exchange['status'])
        ->and(linkApiJson($answer))->toEqual(linkApiJson($exchange['answer']));
})->with(fn(): array => array_map(
    static fn(string $name): array => [$name],
    array_keys(linkApiFile()['site']['exchanges']),
));

test('a message from the site holds what the shared file says', function () {
    when('wp_generate_uuid4')->justReturn('{uuid}');
    $expected = linkApiFile()['messages']['from the site'];
    $this->delivery->nextId = $expected['id'];

    $sent = $this->messages->send([
        'subject'       => $expected['subject'],
        'body'          => $expected['body'],
        'reply_to'      => $expected['reply_to'],
        'member_emails' => ['sue@example.org'],
    ], $this->members->findById(7));

    expect($sent)->toBe($expected['id']);

    expect(RecordingDelivery::open($this->delivery->delivered[0]['envelopes'][0]))->toBe($expected);
});
