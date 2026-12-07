<?php

declare(strict_types=1);

namespace Fellowship\Core;

if (!defined('ABSPATH')) {
    exit;
}

use Fellowship\Admin\ComposePage;
use Fellowship\Admin\DevicesPage;
use Fellowship\Admin\MessagesPage;
use Fellowship\Admin\SettingsPage;
use Closure;
use Fellowship\Auth\AudienceProviders;
use Fellowship\Auth\AudienceRegistry;
use Fellowship\Auth\DeviceCodeStore;
use Fellowship\Auth\FirebaseCustomTokenMinter;
use Fellowship\Auth\IdentityBroker;
use Fellowship\Auth\PasswordAuthenticator;
use Fellowship\Devices\FirebaseDevices;
use Fellowship\Firebase\AdminFunctions;
use Fellowship\Firebase\AttestationSigner;
use Fellowship\Firebase\FirestoreClient;
use Fellowship\Firebase\FirestoreLinkDevices;
use Fellowship\Firebase\FirestoreMessageLog;
use Fellowship\Firebase\CloudLogging;
use Fellowship\Firebase\GoogleTokens;
use Fellowship\Firebase\LiveMembers;
use Fellowship\Sync\FunctionsLog;
use Fellowship\Sync\MemberWatch;
use Fellowship\Sync\RetentionSync;
use Guardian\Firebase\FirebaseDeviceTokenVerifier;
use Unity\Auth\Interfaces\PasswordCredentialRepository;
use Fellowship\Auth\PasswordPolicy;
use Fellowship\Auth\PasswordResetMailer;
use Fellowship\Auth\SignInTokens;
use Fellowship\Auth\StateStore;
use Guardian\Credentials\CredentialStore;
use Guardian\Jwt\JwtVerifier;
use Guardian\ProviderRegistry;
use Guardian\Providers\AppleProvider;
use Guardian\Providers\FacebookProvider;
use Guardian\Providers\GoogleProvider;
use Guardian\Providers\MicrosoftProvider;
use Guardian\Providers\OAuthProvider;
use Fellowship\Devices\MemberGate;
use Fellowship\Cli\DirectoryCli;
use Fellowship\Directory\DirectoryPresenter;
use Fellowship\Messaging\AudienceResolver;
use Fellowship\Messaging\MessageApi;
use Fellowship\Messaging\RecipientResolver;
use Fellowship\Push\ServiceAccount;
use Fellowship\Rest\DeviceAuthController;
use Fellowship\Rest\DirectoryController;
use Fellowship\Rest\FirebaseIdentityController;
use Fellowship\Rest\AttestationController;
use Psr\Container\ContainerInterface;
use Scrutiny\Audit\Interfaces\AuditLogger;
use Unity\Committees\Interfaces\CommitteeRepository;
use Unity\Groups\Interfaces\GroupRepository;
use Unity\Core\Interfaces\Container;
use Unity\Members\Interfaces\MemberRepository;
use Unity\Positions\Interfaces\PositionRepository;

/**
 * Registers Fellowship's services into Unity's container.
 *
 * Fellowship has no container of its own — like Trumpet and Promises it
 * registers into Unity's, which is what lets it type-hint Unity's
 * repositories directly rather than reaching for globals.
 *
 * <b>{@see MemberGate} is registered first and shared</b>, because it is
 * the single answer to "may this person use Link?" and four different
 * things consult it. See that class on why it is one object rather than
 * a rule written out four times.
 *
 * <b>Guardian's objects are registered under Fellowship's own ids</b>
 * ({@see self::PROVIDER_REGISTRY}, {@see self::JWT_VERIFIER}), never under
 * Guardian's class names. Unity's container is shared with every plugin
 * that uses Guardian, and the last to register a class name wins it: until
 * 2.8.1 Fellowship's registry replaced Reach's, and Reach signed people in
 * with Fellowship's Google client.
 */
final class FellowshipServiceProvider
{
    /** Fellowship's Guardian provider registry, read from Fellowship's Settings. */
    public const PROVIDER_REGISTRY = 'fellowship.guardian.providers';

    /** Fellowship's Guardian ID-token verifier, logging to Fellowship's channel. */
    public const JWT_VERIFIER = 'fellowship.guardian.jwt';

    /** Every provider Fellowship registers, by Guardian's name for it. */
    private const PROVIDERS = [
        GoogleProvider::PROVIDER_NAME,
        MicrosoftProvider::PROVIDER_NAME,
        FacebookProvider::PROVIDER_NAME,
        AppleProvider::PROVIDER_NAME,
    ];

    /**
     * Builds a named provider around a credential store: Settings for the
     * registry, an audience's own client for {@see AudienceProviders}.
     * One definition, so the two can never be built differently.
     *
     * @return Closure(string, CredentialStore): ?OAuthProvider
     */
    private static function providerFactory(JwtVerifier $verifier): Closure
    {
        return static fn(string $name, CredentialStore $credentials): ?OAuthProvider => match ($name) {
            GoogleProvider::PROVIDER_NAME    => new GoogleProvider($credentials, $verifier, UserAgent::plugin()),
            MicrosoftProvider::PROVIDER_NAME => new MicrosoftProvider($credentials, $verifier, UserAgent::plugin()),
            FacebookProvider::PROVIDER_NAME  => new FacebookProvider($credentials, $verifier, UserAgent::plugin()),
            AppleProvider::PROVIDER_NAME     => new AppleProvider($credentials, $verifier),
            default                          => null,
        };
    }

    public function register(Container $container): void
    {
        // ── Core ──
        $container->register(Settings::class, fn() => new Settings());
        $container->register(RateLimiter::class, fn() => new RateLimiter());

        // ── Identity ──
        $container->register(MemberGate::class, fn(ContainerInterface $c) => new MemberGate(
            $c->get(MemberRepository::class),
        ));
        // Guardian's verifier, logging to Fellowship's channel and fetching
        // key sets as Fellowship.
        $container->register(self::JWT_VERIFIER, fn() => new JwtVerifier(UserAgent::plugin(), 'fellowship'));
        $container->register(StateStore::class, fn() => new StateStore());
        $container->register(DeviceCodeStore::class, fn() => new DeviceCodeStore());

        $container->register(self::PROVIDER_REGISTRY, function (ContainerInterface $c) {
            $registry = new ProviderRegistry();
            // Registration is the permission model — a provider absent
            // from here is unreachable, not merely unconfigured. See
            // ProviderRegistry. The providers are Guardian's; Settings is
            // the CredentialStore they read client ids and secrets from.
            $settings = $c->get(Settings::class);
            $build = self::providerFactory($c->get(self::JWT_VERIFIER));
            foreach (self::PROVIDERS as $name) {
                $provider = $build($name, $settings);
                if ($provider !== null) {
                    $registry->register($provider);
                }
            }
            return $registry;
        });

        // The same providers rebuilt around an audience's own client, for
        // an audience that brings one. See BringsOwnClient.
        $container->register(AudienceProviders::class, fn(ContainerInterface $c) => new AudienceProviders(
            $c->get(self::PROVIDER_REGISTRY),
            self::providerFactory($c->get(self::JWT_VERIFIER)),
        ));

        // ── Signing in on behalf of other plugins ──
        //
        // One registry, shared: the controller's callback reads it and
        // another plugin writes into it through the broker, on
        // fellowship/loaded. See SignInAudience.
        $container->register(AudienceRegistry::class, fn() => new AudienceRegistry());
        $container->register(IdentityBroker::class, fn(ContainerInterface $c) => new IdentityBroker(
            $c->get(AudienceRegistry::class),
            $c->get(self::PROVIDER_REGISTRY),
            $c->get(StateStore::class),
            $c->get(DeviceCodeStore::class),
            $c->get(FirebaseDevices::class),
            $c->get(AudienceProviders::class),
        ));

        // ── Messages ──
        $container->register(RecipientResolver::class, fn(ContainerInterface $c) => new RecipientResolver(
            $c->get(MemberRepository::class),
            $c->get(CommitteeRepository::class),
            $c->get(MemberGate::class),
        ));

        $container->register(MessageApi::class, fn(ContainerInterface $c) => new MessageApi(
            $c->get(AdminFunctions::class),
            $c->get(RecipientResolver::class),
            $c->get(AuditLogger::class),
        ));

        $container->register(DirectoryCli::class, fn(ContainerInterface $c) => new DirectoryCli(
            $c->get(DirectoryPresenter::class),
            $c->get(Settings::class),
        ));

        $container->register(DirectoryPresenter::class, fn(ContainerInterface $c) => new DirectoryPresenter(
            $c->get(MemberRepository::class),
            $c->get(CommitteeRepository::class),
            $c->get(MemberGate::class),
            // Feature-detected, the way Promises detects Unity's
            // repositories: Unity ships headless and a deployment need not
            // have groups bound. Absent, the directory is built without
            // home groups rather than failing to build — see
            // DirectoryPresenter::groupTitle().
            $c->has(GroupRepository::class) ? $c->get(GroupRepository::class) : null,
            // The same, for intergroup service positions.
            $c->has(PositionRepository::class) ? $c->get(PositionRepository::class) : null,
            // Who has a device on Firebase, for the app's hasDevice flag.
            $c->get(LiveMembers::class),
        ));

        // ── Password sign-in ──
        //
        // The credential store is Unity's, and is deliberately not
        // registered here. Fellowship used to bind its own implementation
        // over its own wp_fellowship_credentials table, and Reach did the
        // same over its own — so a member who set a password in one could
        // not sign into the other with it, and a reset in one left the
        // other stale with nothing to say so. A member has one password.
        //
        // Unity declares the contract and binds nothing to it, as it
        // does for every repository; tsml-for-unity supplies the
        // implementation, into the same container this provider writes
        // into. PasswordAuthenticator below resolves it unchanged.

        $container->register(PasswordPolicy::class, fn(): PasswordPolicy => new PasswordPolicy());

        $container->register(PasswordResetMailer::class, fn(): PasswordResetMailer => new PasswordResetMailer());

        $container->register(PasswordAuthenticator::class, fn(ContainerInterface $c) => new PasswordAuthenticator(
            $c->get(PasswordCredentialRepository::class),
            $c->get(MemberGate::class),
            $c->get(PasswordResetMailer::class),
            $c->get(PasswordPolicy::class),
        ));

        // The service account pushes through, again: it signs the custom
        // tokens a Unity password becomes, and it is who the Functions run as.
        $container->register(FirebaseCustomTokenMinter::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new FirebaseCustomTokenMinter(
                static fn(): ?ServiceAccount => ServiceAccount::fromJson($settings->getFcmServiceAccount()),
            );
        });

        // And it signs what the Functions are told about members, which a phone
        // carries to them. See AttestationSigner on why the phone carries it.
        $container->register(AttestationSigner::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new AttestationSigner(
                static fn(): ?ServiceAccount => ServiceAccount::fromJson($settings->getFcmServiceAccount()),
            );
        });
        $container->register(SignInTokens::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new SignInTokens(
                $c->get(self::JWT_VERIFIER),
                static fn(): string => ServiceAccount::fromJson($settings->getFcmServiceAccount())->projectId ?? '',
            );
        });

        // ── Firebase ──
        //
        // The same service account again, for Firestore and the admin Functions.
        $container->register(GoogleTokens::class, fn() => new GoogleTokens());
        $container->register(FirestoreClient::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new FirestoreClient(
                static fn(): ?ServiceAccount => ServiceAccount::fromJson($settings->getFcmServiceAccount()),
                $c->get(GoogleTokens::class),
            );
        });
        $container->register(AdminFunctions::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new AdminFunctions(
                static fn(): ?ServiceAccount => ServiceAccount::fromJson($settings->getFcmServiceAccount()),
                $c->get(GoogleTokens::class),
            );
        });
        $container->register(LiveMembers::class, fn(ContainerInterface $c) => new LiveMembers(
            $c->get(FirestoreClient::class),
        ));
        $container->register(FirebaseDevices::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new FirebaseDevices(
                new FirebaseDeviceTokenVerifier($c->get(self::JWT_VERIFIER)),
                static fn(): string => ServiceAccount::fromJson($settings->getFcmServiceAccount())->projectId ?? '',
                $c->get(FirestoreClient::class),
                $c->get(MemberRepository::class),
                $c->get(MemberGate::class),
            );
        });
        $container->register(RetentionSync::class, fn(ContainerInterface $c) => new RetentionSync(
            $c->get(Settings::class),
            $c->get(AdminFunctions::class),
        ));
        $container->register(MemberWatch::class, fn(ContainerInterface $c) => new MemberWatch(
            $c->get(MemberRepository::class),
            $c->get(MemberGate::class),
            $c->get(FirestoreClient::class),
            $c->get(AdminFunctions::class),
            $c->get(RetentionSync::class),
        ));
        $container->register(CloudLogging::class, function (ContainerInterface $c) {
            $settings = $c->get(Settings::class);
            return new CloudLogging(
                static fn(): ?ServiceAccount => ServiceAccount::fromJson($settings->getFcmServiceAccount()),
                $c->get(GoogleTokens::class),
            );
        });
        $container->register(FunctionsLog::class, fn(ContainerInterface $c) => new FunctionsLog(
            $c->get(Settings::class),
            $c->get(CloudLogging::class),
        ));

        // ── REST ──
        $container->register(DeviceAuthController::class, fn(ContainerInterface $c) => new DeviceAuthController(
            $c->get(self::PROVIDER_REGISTRY),
            $c->get(StateStore::class),
            $c->get(DeviceCodeStore::class),
            $c->get(MemberGate::class),
            $c->get(RateLimiter::class),
            $c->get(AuditLogger::class),
            $c->get(PasswordAuthenticator::class),
            $c->get(AudienceRegistry::class),
            $c->get(AudienceProviders::class),
        ));

        $container->register(DirectoryController::class, fn(ContainerInterface $c) => new DirectoryController(
            $c->get(DirectoryPresenter::class),
            $c->get(Settings::class),
            $c->get(AuditLogger::class),
            $c->get(FirebaseDevices::class),
        ));

        $container->register(FirebaseIdentityController::class, fn(ContainerInterface $c) => new FirebaseIdentityController(
            $c->get(PasswordAuthenticator::class),
            $c->get(MemberGate::class),
            $c->get(FirebaseCustomTokenMinter::class),
            $c->get(RateLimiter::class),
        ));

        $container->register(AudienceResolver::class, fn(ContainerInterface $c) => new AudienceResolver(
            $c->get(RecipientResolver::class),
            $c->get(Settings::class),
        ));

        $container->register(AttestationController::class, fn(ContainerInterface $c) => new AttestationController(
            $c->get(AttestationSigner::class),
            $c->get(SignInTokens::class),
            $c->get(FirebaseDevices::class),
            $c->get(MemberRepository::class),
            $c->get(MemberGate::class),
            $c->get(AudienceResolver::class),
            $c->get(RateLimiter::class),
            $c->get(AuditLogger::class),
        ));

        // ── Admin ──
        $container->register(MessagesPage::class, fn(ContainerInterface $c) => new MessagesPage(
            new FirestoreMessageLog($c->get(FirestoreClient::class)),
            $c->get(MemberRepository::class),
        ));
        $container->register(ComposePage::class, fn(ContainerInterface $c) => new ComposePage(
            $c->get(MessageApi::class),
            $c->get(CommitteeRepository::class),
            $c->get(MemberGate::class),
            // The address book Link is given, so an admin choosing one
            // member chooses from exactly the list a member would.
            $c->get(DirectoryPresenter::class),
        ));
        $container->register(DevicesPage::class, fn(ContainerInterface $c) => new DevicesPage(
            new FirestoreLinkDevices($c->get(FirestoreClient::class), $c->get(AdminFunctions::class)),
            $c->get(MemberRepository::class),
            $c->get(AuditLogger::class),
            $c->get(PasswordAuthenticator::class),
            $c->get(MemberGate::class),
        ));
        $container->register(SettingsPage::class, fn(ContainerInterface $c) => new SettingsPage(
            $c->get(Settings::class),
            $c->get(RetentionSync::class),
            $c->get(FunctionsLog::class),
        ));
    }
}
