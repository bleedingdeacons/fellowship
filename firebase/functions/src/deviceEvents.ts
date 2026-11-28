import { FieldValue } from 'firebase-admin/firestore';
import { Caller, Deps } from './deps';

/**
 * A record of every change to a member's devices, in `deviceEvents`.
 *
 * <b>Fellowship decides who a member is</b>, so a compromised site could enrol a
 * phone as any member or replace a key. That can't be stopped without moving the
 * member list out of WordPress, so it is made visible instead: each change is
 * recorded here, in the same write as the change itself.
 *
 * The site can't alter the record. Its account can only read Firestore, the rules
 * refuse every client, and no admin function deletes an entry, erasure included.
 * The sweep removes entries after DEVICE_EVENT_RETENTION_DAYS, whatever the site's
 * message retention says.
 *
 * Like everything else here, an entry holds ids, never an address or a name.
 */

export type DeviceEventKind =
  | 'enrol'
  | 'replaceKey'
  | 'takeOver'
  | 'signOut'
  | 'adminRevoke'
  | 'adminRemove'
  | 'adminRevokeMember';

/**
 * What made the change. `member` is a person's sign-in, `device` the device's own
 * token, and `site` an admin function, which only Fellowship can call.
 */
export interface Cause {
  kind: DeviceEventKind;
  actor: 'member' | 'device' | 'site';
  /** Firebase's `sign_in_provider`: `google.com`, `apple.com`, or `custom` for a password or a device. */
  signInProvider: string | null;
}

export function byMember(kind: DeviceEventKind, caller: Caller): Cause {
  return { kind, actor: 'member', signInProvider: providerOf(caller) };
}

export function byDevice(kind: DeviceEventKind, caller: Caller): Cause {
  return { kind, actor: 'device', signInProvider: providerOf(caller) };
}

export function bySite(kind: DeviceEventKind): Cause {
  return { kind, actor: 'site', signInProvider: null };
}

/** A new entry, to be written in the same transaction or batch as the change. */
export function deviceEvent(
  deps: Deps,
  cause: Cause,
  device: { memberId: number; deviceId: string; platform: unknown },
  extra: Record<string, unknown> = {},
) {
  return {
    ref: deps.db.collection('deviceEvents').doc(),
    data: {
      memberId: device.memberId,
      deviceId: device.deviceId,
      kind: cause.kind,
      actor: cause.actor,
      signInProvider: cause.signInProvider,
      platform: typeof device.platform === 'string' ? device.platform : null,
      at: FieldValue.serverTimestamp(),
      ...extra,
    },
  };
}

function providerOf(caller: Caller): string | null {
  return caller.token.firebase?.sign_in_provider ?? null;
}
