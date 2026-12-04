import { constants, createPublicKey, randomBytes, verify } from 'node:crypto';
import { DocumentSnapshot, FieldValue } from 'firebase-admin/firestore';
import { HttpsError } from 'firebase-functions/v2/https';
import {
  LABEL_MAX_LENGTH,
  MAX_DEVICES_PER_MEMBER,
  PUBLIC_KEY_MAX_LENGTH,
  PUBLIC_KEY_MIN_BITS,
  PUSH_TOKEN_MAX_LENGTH,
  TAKEOVER_SKEW_SECONDS,
} from './config';
import { Caller, Deps, nowSeconds } from './deps';
import { byDevice, byMember, Cause, deviceEvent } from './deviceEvents';
import { discardIdentity, identifyMember, proveMember, spendSignIn } from './identity';

/**
 * Each device is its own Firebase user, with the device id as its uid and the
 * member id as a claim. That mirrors Fellowship's device token: one credential
 * per phone, which can be cut off without touching the member's other phones.
 *
 * Every change here is recorded in deviceEvents, in the same write as the change.
 */

export interface LiveDevice {
  deviceId: string;
  memberId: number;
}

type Data = Record<string, unknown>;

export async function enrol(deps: Deps, caller: Caller | undefined, data: Data) {
  const memberId = await proveMember(deps, caller, data.attestation);

  const publicKey = requirePublicKey(data.publicKey);
  const platform = requirePlatform(data.platform);
  const deviceId = `d_${randomBytes(16).toString('hex')}`;

  await deps.auth.createUser({ uid: deviceId });

  try {
    await deps.auth.setCustomUserClaims(deviceId, { memberId, kind: 'device' });

    const devices = deps.db.collection('devices');
    const fellow = deps.db.collection('fellows').doc(String(memberId));

    // In a transaction, so two sign-ins at once cannot both take the last place,
    // nor both be the member's first.
    await deps.db.runTransaction(async (tx) => {
      const all = await tx.get(devices.where('memberId', '==', memberId));
      const joined = await tx.get(fellow);
      const live = all.docs.filter((device) => device.get('status') === 'live');
      if (live.length >= MAX_DEVICES_PER_MEMBER) {
        throw new HttpsError(
          'failed-precondition',
          `This member already has ${MAX_DEVICES_PER_MEMBER} devices enrolled. Remove one before adding another.`,
          { reason: 'fellowship_too_many_devices' },
        );
      }

      const event = deviceEvent(deps, byMember('enrol', caller as Caller), { memberId, deviceId, platform });

      tx.create(devices.doc(deviceId), {
        memberId,
        platform,
        publicKey,
        label: optionalString(data.label, LABEL_MAX_LENGTH),
        pushToken: optionalString(data.pushToken, PUSH_TOKEN_MAX_LENGTH),
        status: 'live',
        keyFault: false,
        tokensValidAfter: 0,
        createdAt: FieldValue.serverTimestamp(),
        lastSeenAt: FieldValue.serverTimestamp(),
      });
      tx.create(event.ref, event.data);

      // Who has joined Link; see fellows.ts. A member whose phones predate the
      // record is entered too, but not welcomed: they joined long ago.
      if (!joined.exists) {
        tx.create(fellow, { memberId, joinedAt: FieldValue.serverTimestamp(), welcome: all.empty });
      }
    });
  } catch (error) {
    await deps.auth.deleteUser(deviceId).catch(() => undefined);
    throw error;
  }

  const token = await deps.auth.createCustomToken(deviceId);

  await discardIdentity(deps, caller);

  return { deviceId, memberId, token };
}

export async function replaceKey(deps: Deps, caller: Caller | undefined, data: Data) {
  const memberId = await proveMember(deps, caller, data.attestation);
  const publicKey = requirePublicKey(data.publicKey);
  const device = await membersLiveDevice(deps, data.deviceId, memberId);

  const event = deviceEvent(deps, byMember('replaceKey', caller as Caller), {
    memberId,
    deviceId: device.id,
    platform: device.get('platform'),
  });

  await deps.db.batch()
    .update(device.ref, { publicKey, keyFault: false, lastSeenAt: FieldValue.serverTimestamp() })
    .create(event.ref, event.data)
    .commit();

  await discardIdentity(deps, caller);

  return { deviceId: device.id };
}

/**
 * Moves a device to the phone restoring a backup, and cuts the old phone off.
 *
 * The key has to match, so a backup from before a key replacement cannot take
 * the device back, and the device has to be live, so an admin's revoke stays
 * final. Link enrols as new when this refuses, with the same sign-in, because
 * an Apple or Google credential can't be presented twice. So the sign-in is only
 * spent once every check has passed.
 *
 * <b>The public key alone proves little</b>, because resolveAudience hands it to
 * every sender. So a phone may also sign takeoverStatement() with the private key,
 * in `keySignature`. Until every Link sends one, a takeover without it is still
 * accepted, and recorded with `keyProved: false`. A signature that doesn't verify is
 * refused as a key mismatch, which Link already answers by enrolling as new.
 */
export async function takeOverDevice(deps: Deps, caller: Caller | undefined, data: Data) {
  const memberId = await identifyMember(deps, caller, data.attestation);
  const signIn = caller as Caller;
  const publicKey = requirePublicKey(data.publicKey);
  const moved: Data = {};

  if (data.platform !== undefined) {
    moved.platform = requirePlatform(data.platform);
  }

  if (data.label !== undefined) {
    moved.label = optionalString(data.label, LABEL_MAX_LENGTH);
  }

  const device = await membersLiveDevice(deps, data.deviceId, memberId);
  if (device.get('publicKey') !== publicKey) {
    throw keyMismatch();
  }

  const keyProved = data.keySignature !== undefined;
  if (keyProved && !signedWithKey(publicKey, takeoverStatement(device.id, signIn), data.keySignature)) {
    throw keyMismatch();
  }

  await spendSignIn(deps, caller);

  const event = deviceEvent(
    deps,
    byMember('takeOver', signIn),
    { memberId, deviceId: device.id, platform: moved.platform ?? device.get('platform') },
    {
      keyProved,
      previous: { platform: device.get('platform') ?? null, label: device.get('label') ?? null },
    },
  );

  await deps.auth.revokeRefreshTokens(device.id);
  await deps.db.batch()
    .update(device.ref, {
      ...moved,
      tokensValidAfter: nowSeconds(deps) - TAKEOVER_SKEW_SECONDS,
      pushToken: optionalString(data.pushToken, PUSH_TOKEN_MAX_LENGTH),
      keyFault: false,
      lastSeenAt: FieldValue.serverTimestamp(),
    })
    .create(event.ref, event.data)
    .commit();

  const token = await deps.auth.createCustomToken(device.id);

  await discardIdentity(deps, caller);

  return { deviceId: device.id, memberId, token };
}

/**
 * What a phone signs to take over a device. It is bound to this sign-in, which
 * works only once, so a signature can't be replayed and needs no nonce from here.
 * Link signs its UTF-8 bytes with RSA-PSS and SHA-256, with a salt the length of
 * the hash, and sends the signature base64-encoded.
 */
export function takeoverStatement(deviceId: string, caller: Caller): string {
  return `takeover:${deviceId}:${caller.uid}:${Number(caller.token.auth_time)}`;
}

export async function signOut(deps: Deps, caller: Caller | undefined) {
  const device = await requireLiveDevice(deps, caller);

  await revokeDevice(deps, device.deviceId, byDevice('signOut', caller as Caller));

  return {};
}

/** The token stops working and the row stays, showing it existed. */
export async function revokeDevice(deps: Deps, deviceId: string, cause: Cause): Promise<void> {
  const ref = deps.db.collection('devices').doc(deviceId);

  await deps.db.runTransaction(async (tx) => {
    const device = await tx.get(ref);
    if (!device.exists) {
      throw noSuchDevice();
    }

    const event = deviceEvent(deps, cause, {
      memberId: device.get('memberId'),
      deviceId,
      platform: device.get('platform'),
    });

    tx.update(ref, {
      status: 'revoked',
      pushToken: null,
      revokedAt: FieldValue.serverTimestamp(),
    });
    tx.create(event.ref, event.data);
  });

  await cutOffUser(deps, deviceId);
}

/**
 * Destroys the evidence the device ever existed, inbox included, but not its
 * record in deviceEvents: erasing that would let whoever asked hide that they had.
 * The record is written first, so a removal that fails part way is still recorded.
 */
export async function removeDevice(deps: Deps, deviceId: string, cause: Cause): Promise<void> {
  const ref = deps.db.collection('devices').doc(deviceId);
  const device = await ref.get();

  if (device.exists) {
    const event = deviceEvent(deps, cause, {
      memberId: device.get('memberId'),
      deviceId,
      platform: device.get('platform'),
    });

    await event.ref.create(event.data);
  }

  await deps.db.recursiveDelete(ref);

  await deps.auth.deleteUser(deviceId).catch((error: { code?: string }) => {
    if (error.code !== 'auth/user-not-found') {
      throw error;
    }
  });
}

/**
 * The caller, if it is a live device. Firestore's rules make the same check for
 * direct reads. A callable has to make it here, because a revoked device's
 * token stays valid until it expires.
 */
export async function requireLiveDevice(deps: Deps, caller: Caller | undefined): Promise<LiveDevice> {
  if (caller === undefined || caller.token.kind !== 'device' || !Number.isInteger(caller.token.memberId)) {
    throw notSignedIn();
  }

  const device = await deps.db.collection('devices').doc(caller.uid).get();

  if (
    !device.exists
    || device.get('status') !== 'live'
    || Number(caller.token.auth_time) < Number(device.get('tokensValidAfter') ?? 0)
  ) {
    throw notSignedIn();
  }

  return { deviceId: caller.uid, memberId: caller.token.memberId as number };
}

async function membersLiveDevice(deps: Deps, deviceId: unknown, memberId: number): Promise<DocumentSnapshot> {
  if (typeof deviceId !== 'string' || deviceId === '' || deviceId.includes('/')) {
    throw new HttpsError('invalid-argument', 'Which device?', { reason: 'fellowship_bad_request' });
  }

  const device = await deps.db.collection('devices').doc(deviceId).get();

  // The same answer whether it is somebody else's or does not exist, so ids
  // cannot be walked to learn which are real.
  if (!device.exists || device.get('memberId') !== memberId) {
    throw noSuchDevice();
  }

  if (device.get('status') !== 'live') {
    throw new HttpsError('failed-precondition', 'That device has been removed.', {
      reason: 'fellowship_device_revoked',
    });
  }

  return device;
}

async function cutOffUser(deps: Deps, deviceId: string): Promise<void> {
  try {
    await deps.auth.updateUser(deviceId, { disabled: true });
    await deps.auth.revokeRefreshTokens(deviceId);
  } catch (error) {
    if ((error as { code?: string }).code !== 'auth/user-not-found') {
      throw error;
    }
  }
}

/** Whether `signature` is the device's private key signing `statement`. */
function signedWithKey(publicKey: string, statement: string, signature: unknown): boolean {
  if (typeof signature !== 'string' || signature === '' || signature.length > PUBLIC_KEY_MAX_LENGTH) {
    return false;
  }

  try {
    return verify(
      'sha256',
      Buffer.from(statement, 'utf8'),
      {
        key: createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' }),
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
      },
      Buffer.from(signature, 'base64'),
    );
  } catch {
    return false;
  }
}

function requirePublicKey(value: unknown): string {
  const refused = new HttpsError('invalid-argument', 'That public key could not be read.', {
    reason: 'fellowship_bad_public_key',
  });

  if (typeof value !== 'string' || value === '' || value.length > PUBLIC_KEY_MAX_LENGTH) {
    throw refused;
  }

  const encoded = value.replace(/\s+/g, '');

  try {
    const key = createPublicKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'spki' });
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    if (key.asymmetricKeyType !== 'rsa' || bits < PUBLIC_KEY_MIN_BITS) {
      throw refused;
    }
  } catch {
    throw refused;
  }

  return encoded;
}

function requirePlatform(value: unknown): string {
  if (value !== 'android' && value !== 'ios') {
    throw new HttpsError('invalid-argument', 'Unknown platform.', { reason: 'fellowship_bad_request' });
  }

  return value;
}

function optionalString(value: unknown, maxLength: number): string | null {
  return typeof value === 'string' && value !== '' ? value.slice(0, maxLength) : null;
}

function noSuchDevice(): HttpsError {
  return new HttpsError('not-found', 'No such device.', { reason: 'fellowship_no_such_device' });
}

function keyMismatch(): HttpsError {
  return new HttpsError('failed-precondition', 'That backup is for an older key.', {
    reason: 'fellowship_key_mismatch',
  });
}

function notSignedIn(): HttpsError {
  return new HttpsError('unauthenticated', 'This device is not signed in.', {
    reason: 'fellowship_unauthenticated',
  });
}
