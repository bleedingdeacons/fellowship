/** Where the Functions run. Firestore is here too, and cannot move. */
export const REGION = 'europe-west2';

/**
 * Who the Functions run as. It has no key: it signs a phone's custom token through
 * Google's IAM API, as itself, and nothing outside Google holds its credentials.
 */
export const RUNTIME_ACCOUNT = 'fellowship-functions@fellowship-510917.iam.gserviceaccount.com';

/**
 * The service account Fellowship holds, whose key is on the WordPress server.
 * Fellowship signs what a phone carries here with that key, and it is the only
 * caller allowed to invoke the admin functions. Beyond that it can only read
 * Firestore and the Functions' log, so the key alone can't write there, send a push or manage sign-ins.
 */
export const SITE_ACCOUNT = 'fellowship-site@fellowship-510917.iam.gserviceaccount.com';

/**
 * Whose statements are believed, and who may call the admin functions. A list so
 * the site can move to another account: add it here, deploy, switch the site's
 * key, then take the old one out and deploy again.
 */
export const SITE_ACCOUNTS: readonly string[] = [SITE_ACCOUNT];

/** Who Fellowship signs a statement for. See AttestationSigner::audience(). */
export const ATTESTATION_AUDIENCE = 'fellowship-functions:fellowship-510917';

/** Fellowship signs for five minutes. Anything longer wasn't signed by it. */
export const ATTESTATION_MAX_LIFETIME_SECONDS = 300;

/**
 * Who the kill switch runs as. It holds Billing Account Administrator, the one
 * role here that reaches beyond this project, so it is kept away from the site's
 * account, whose key sits on the WordPress server. It has no key of its own.
 */
export const KILL_SWITCH_ACCOUNT = 'budget-kill-switch@fellowship-510917.iam.gserviceaccount.com';

/** The billing account the kill switch's readiness check asks about. */
export const BILLING_ACCOUNT = 'billingAccounts/0119D8-80D310-ABF3B3';

/** Matches MAX_DEVICES_PER_MEMBER in Fellowship's DeviceAuthController. */
export const MAX_DEVICES_PER_MEMBER = 5;

/** Matches SEND_MAX and SEND_WINDOW in Fellowship's MessageController. */
export const SEND_MAX = 20;
export const SEND_WINDOW_SECONDS = 900;

/** How long after a sign-in its token may still prove a member. */
export const MAX_AUTH_AGE_SECONDS = 300;
export const CLOCK_SKEW_SECONDS = 60;

/** How long after its last use a sign-in that came to nothing is deleted. Long past being any use. */
export const LEFTOVER_SIGN_IN_SECONDS = 86400;

/**
 * A takeover cuts off tokens from before it, with a little room so the new
 * phone's own sign-in is not refused by a difference between clocks.
 */
export const TAKEOVER_SKEW_SECONDS = 5;

/** The most an envelope may be, `c` and `p` together. */
export const ENVELOPE_MAX_LENGTH = 64 * 1024;

/**
 * The most of one that goes in a push. A bigger one is left in the inbox for the
 * phone to fetch. FCM and APNs both stop at 4KB, and on an iPhone that has to hold
 * the JSON around it and what FCM adds too.
 */
export const PUSH_ENVELOPE_MAX_LENGTH = 3500;

/** Firestore allows at most 30 values in an `in` query. */
export const IN_QUERY_LIMIT = 30;

/** X-Wing, which messages are sealed to, and ML-DSA-65, which a takeover is signed with. */
export const KEM_PUBLIC_KEY_BYTES = 1216;
export const SIGNING_PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;

export const LABEL_MAX_LENGTH = 200;
export const PUSH_TOKEN_MAX_LENGTH = 512;

/**
 * How long the record of device changes is kept. Apart from the site's message
 * retention on purpose: the site must not be able to shorten its own audit trail.
 */
export const DEVICE_EVENT_RETENTION_DAYS = 365;
