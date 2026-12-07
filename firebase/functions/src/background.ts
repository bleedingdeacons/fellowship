import type { UserRecord } from 'firebase-admin/auth';
import { DocumentReference, FieldValue, Timestamp } from 'firebase-admin/firestore';
import * as logger from 'firebase-functions/logger';
import { DEVICE_EVENT_RETENTION_DAYS, LEFTOVER_SIGN_IN_SECONDS, PUSH_ENVELOPE_MAX_LENGTH } from './config';
import { Deps, nowSeconds } from './deps';

/**
 * What runs without anybody calling it: pushes, notices of device changes, the
 * counts behind the ticks and the retention sweep.
 */

const UNREGISTERED_CODES = [
  'messaging/registration-token-not-registered',
  'messaging/invalid-registration-token',
];

const SECONDS_IN_A_DAY = 86400;

/** The most users Firebase Auth lists or deletes at once. */
const AUTH_BATCH = 1000;

/**
 * Pushes an inbox entry to its device.
 *
 * <b>Nothing readable goes through Google.</b> The sender's name and everything
 * else is inside the sealed payload. `s` is an opaque member id, which lets the
 * phone check the sealed sender against what the server recorded.
 *
 * An envelope too big for a push is left out of it, and the phone reads it from its
 * inbox by the id.
 *
 * A failed push is logged and left. The entry is safe in the inbox and the phone
 * polls, so push is the fast path rather than the reliable one.
 */
export async function pushInboxEntry(
  deps: Deps,
  deviceId: string,
  messageId: string,
  entry: { c: string; p: string; senderMemberId: number },
): Promise<void> {
  const device = deps.db.collection('devices').doc(deviceId);
  const token = (await device.get()).get('pushToken');

  if (typeof token !== 'string' || token === '') {
    return;
  }

  const { c, p } = entry;

  // Every value in an FCM data payload must be a string.
  const data = {
    v: '1',
    id: messageId,
    s: String(entry.senderMemberId),
    ...(c.length + p.length <= PUSH_ENVELOPE_MAX_LENGTH ? { c, p } : {}),
  };

  await pushTo(deps, device, token, data, 'A push failed; the phone will collect the message by polling');
}

/** The changes that give somebody a key to the member's future messages. */
const NOTIFIED_KINDS = ['enrol', 'replaceKey', 'takeOver'];

/**
 * Tells a member's other phones that a phone was added, re-keyed or taken over.
 *
 * <b>It says that something happened, and nothing else.</b> The kind and the
 * entry's id, no name and no date: the phone reads the entry itself, over its own
 * signed-in connection, which the rules allow for its own member's entries.
 *
 * The phone the change was made on isn't told: it made the change, and after a
 * takeover that device id belongs to the new phone. A member whose only phone
 * this was has nobody to tell; the admin screen shows it.
 *
 * A failed push is logged and left. Link also checks its history at every sync,
 * so a push that doesn't arrive, or a push token somebody cleared, still ends in
 * the member seeing it. A trigger can run twice; Link keys the notification on
 * the entry's id, so a repeat replaces itself.
 */
export async function pushDeviceNotice(
  deps: Deps,
  eventId: string,
  event: { memberId?: unknown; deviceId?: unknown; kind?: unknown },
): Promise<void> {
  if (typeof event.kind !== 'string' || !NOTIFIED_KINDS.includes(event.kind) || !Number.isInteger(event.memberId)) {
    return;
  }

  const live = await deps.db.collection('devices')
    .where('memberId', '==', event.memberId)
    .where('status', '==', 'live')
    .get();

  const notice = { v: '1', t: 'device', e: eventId, kind: event.kind };

  await Promise.all(
    live.docs
      .filter((device) => device.id !== event.deviceId)
      .map((device) => {
        const token = device.get('pushToken');

        return typeof token === 'string' && token !== ''
          ? pushTo(deps, device.ref, token, notice, 'A device notice failed; the phone will see it at its next sync')
          : undefined;
      }),
  );
}

/** A data-only push, with a token FCM no longer knows cleared from the device. */
export async function pushTo(
  deps: Deps,
  device: DocumentReference,
  token: string,
  data: Record<string, string>,
  failure: string,
): Promise<void> {
  try {
    await deps.push({
      token,
      data,
      // Wakes the app from Doze. At normal priority a data message can wait for
      // a maintenance window, which looks the same as not arriving.
      android: { priority: 'high' },
      apns: {
        // 5 is what APNs requires for a silent push; it rejects 10 without an alert.
        headers: { 'apns-priority': '5', 'apns-push-type': 'background' },
        payload: { aps: { contentAvailable: true }, ...data },
      },
    });
  } catch (error) {
    if (UNREGISTERED_CODES.includes((error as { code?: string }).code ?? '')) {
      await device.update({ pushToken: null });
      return;
    }

    logger.warn(failure, { error: String(error) });
  }
}

type Receipt = { receivedAt?: unknown; readAt?: unknown };

/**
 * Keeps a message's counts in step with its receipts. Reading counts as receiving.
 *
 * <b>Each member is counted once for each, whatever arrives.</b> A trigger can run
 * more than once for one write, so what was counted is recorded beside the message
 * in `tallies/{memberId}`, in the same transaction as the count. A receipt that
 * already had a time before this write was counted then, before tallies existed or
 * by an earlier run, so it is marked and not counted again.
 */
export async function countReceipt(
  deps: Deps,
  messageId: string,
  memberId: string,
  before: Receipt | undefined,
  after: Receipt | undefined,
): Promise<void> {
  if (after === undefined) {
    return;
  }

  const received = (receipt: Receipt | undefined) => Boolean(receipt?.receivedAt || receipt?.readAt);
  const read = (receipt: Receipt | undefined) => Boolean(receipt?.readAt);

  if (!received(after)) {
    return;
  }

  const message = deps.db.collection('messages').doc(messageId);
  const tally = message.collection('tallies').doc(memberId);

  await deps.db.runTransaction(async (tx) => {
    const [sent, counted] = await Promise.all([tx.get(message), tx.get(tally)]);

    // Swept since the receipt was written; there is nothing left to count on.
    if (!sent.exists) {
      return;
    }

    const update: Record<string, FieldValue> = {};
    const marks: Record<string, boolean> = {};

    if (counted.get('received') !== true) {
      marks.received = true;
      if (!received(before)) {
        update.receivedCount = FieldValue.increment(1);
      }
    }

    if (read(after) && counted.get('read') !== true) {
      marks.read = true;
      if (!read(before)) {
        update.readCount = FieldValue.increment(1);
      }
    }

    if (Object.keys(update).length > 0) {
      tx.update(message, update);
    }

    if (Object.keys(marks).length > 0) {
      tx.set(tally, marks, { merge: true });
    }
  });
}

/**
 * Deletes what has passed the site's retention window, and spent sign-ins that
 * can no longer be replayed. With no window set, or zero, messages are kept.
 *
 * The record of device changes has its own fixed window, which the site's
 * setting doesn't reach.
 */
export async function sweep(deps: Deps): Promise<void> {
  const now = nowSeconds(deps);
  const writer = deps.db.bulkWriter();

  const spent = await deps.db.collection('spentIdentities').where('expireAt', '<', now).get();
  spent.docs.forEach((doc) => writer.delete(doc.ref));

  const eventCutoff = Timestamp.fromMillis((now - DEVICE_EVENT_RETENTION_DAYS * SECONDS_IN_A_DAY) * 1000);
  const events = await deps.db.collection('deviceEvents').where('at', '<', eventCutoff).get();
  events.docs.forEach((doc) => writer.delete(doc.ref));

  const config = await deps.db.collection('config').doc('messaging').get();
  const days = Number(config.get('retentionDays') ?? 0);

  if (days > 0) {
    const cutoff = Timestamp.fromMillis((now - days * SECONDS_IN_A_DAY) * 1000);

    const entries = await deps.db.collectionGroup('inbox').where('createdAt', '<', cutoff).get();
    entries.docs.forEach((doc) => writer.delete(doc.ref));

    const messages = await deps.db.collection('messages').where('createdAt', '<', cutoff).get();
    await Promise.all(messages.docs.map((doc) => deps.db.recursiveDelete(doc.ref)));
  }

  await writer.close();

  await discardLeftoverSignIns(deps);
}

/**
 * Deletes the Firebase users of sign-ins that came to nothing.
 *
 * Signing in makes the user, address and all, before anybody has asked whether it is
 * a member's. Enrolling deletes it (see discardIdentity), but somebody refused, or
 * who gave up, never gets that far.
 */
async function discardLeftoverSignIns(deps: Deps): Promise<void> {
  const cutoff = deps.now() - LEFTOVER_SIGN_IN_SECONDS * 1000;
  const leftover: string[] = [];
  let page: string | undefined;

  do {
    const { users, pageToken } = await deps.auth.listUsers(AUTH_BATCH, page);
    leftover.push(...users.filter((user) => !isDevice(user) && lastSignedIn(user) < cutoff).map((user) => user.uid));
    page = pageToken;
  } while (page);

  for (let from = 0; from < leftover.length; from += AUTH_BATCH) {
    const { successCount, failureCount } = await deps.auth.deleteUsers(leftover.slice(from, from + AUTH_BATCH));

    logger.info('Deleted sign-ins that came to nothing', { deleted: successCount });
    if (failureCount > 0) {
      logger.error('Could not delete sign-ins that came to nothing', { left: failureCount });
    }
  }
}

/** Both tests, because deleting a device's user by mistake signs the phone out. */
function isDevice(user: UserRecord): boolean {
  return user.customClaims?.kind === 'device' || user.uid.startsWith('d_');
}

function lastSignedIn(user: UserRecord): number {
  const { creationTime, lastSignInTime } = user.metadata;

  return Math.max(Date.parse(creationTime), lastSignInTime ? Date.parse(lastSignInTime) : 0);
}
