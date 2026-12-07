<?php

declare(strict_types=1);

namespace Fellowship\Auth;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Why {@see SignInTokens} refused a sign-in.
 *
 * For the log only. Whoever asked is told the same thing every time, because which
 * check failed helps only somebody probing.
 */
enum SignInRefusal: string
{
    case NotAToken = 'not_a_token';

    /** Not signed by Google, for another project, or expired. */
    case NotVerified = 'token_not_verified';

    /** Genuine, but without the user or the time it needs. */
    case Incomplete = 'token_incomplete';

    case TooOld = 'sign_in_too_old';

    case AddressNotVerified = 'address_not_verified';

    /** Anonymous, a device, or any other way of signing in that proves nobody. */
    case NotAPerson = 'not_a_person';
}
