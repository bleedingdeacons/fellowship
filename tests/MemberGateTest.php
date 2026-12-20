<?php

declare(strict_types=1);

namespace Fellowship\Tests;

use Fellowship\Devices\MemberGate;
use Unity\Testing\Doubles\InMemoryMemberRepository;
use Unity\Testing\Doubles\MemberStub;

/** Who may use Link: a verified member with a usable personal email. */

covers(\Fellowship\Devices\MemberGate::class);

test('only a verified member with a usable email may use Link', function (string $email, bool $verified, bool $allowed) {
    $member = new MemberStub(id: 7, personalEmail: $email, verified: $verified);
    $gate = new MemberGate(new InMemoryMemberRepository([$member]));

    expect($gate->isAuthorised($member))->toBe($allowed)
        ->and($gate->authorisedMember($email) !== null)->toBe($allowed);
})->with([
    'verified'                => ['dave@example.org', true, true],
    'not verified'            => ['dave@example.org', false, false],
    'verified, but no email'  => ['', true, false],
    'verified, but not email' => ['n/a', true, false],
]);

test('nobody is not a member', function () {
    $gate = new MemberGate(new InMemoryMemberRepository());

    expect($gate->isAuthorised(null))->toBeFalse()
        ->and($gate->authorisedMember('nobody@example.org'))->toBeNull();
});
