import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
  RulesTestEnvironment,
} from '@firebase/rules-unit-testing';
import {
  collection,
  deleteDoc,
  doc,
  documentId,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  deleteField,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { PROJECT } from './support';

let env: RulesTestEnvironment;

const NOW = Math.floor(Date.now() / 1000);

beforeAll(async () => {
  const [host, port] = String(process.env.FIRESTORE_EMULATOR_HOST).split(':');

  env = await initializeTestEnvironment({
    projectId: PROJECT,
    firestore: {
      host,
      port: Number(port),
      rules: readFileSync(resolve(__dirname, '../../firestore.rules'), 'utf8'),
    },
  });
});

afterAll(async () => {
  await env.cleanup();
});

beforeEach(async () => {
  await env.clearFirestore();

  await env.withSecurityRulesDisabled(async (context) => {
    const db = context.firestore();
    const device = (memberId: number, status: string, tokensValidAfter = 0) => ({
      memberId,
      status,
      tokensValidAfter,
      kemPublicKey: 'key',
      signingPublicKey: 'key',
      pushToken: 'push',
      keyFault: false,
    });

    await setDoc(doc(db, 'devices/d_dave'), device(7, 'live'));
    await setDoc(doc(db, 'devices/d_sue'), device(8, 'live'));
    await setDoc(doc(db, 'devices/d_gone'), device(7, 'revoked'));
    await setDoc(doc(db, 'devices/d_moved'), device(7, 'live', NOW));
    await setDoc(doc(db, 'devices/d_dave/inbox/m1'), { v: 1, c: 'c', p: 'p', senderMemberId: 8 });
    await setDoc(doc(db, 'devices/d_gone/inbox/m1'), { v: 1, c: 'c', p: 'p', senderMemberId: 8 });
    await setDoc(doc(db, 'messages/m1'), { senderMemberId: 8, recipientMemberIds: [7], receivedCount: 0, readCount: 0 });
    await setDoc(doc(db, 'config/messaging'), { retentionDays: 180 });
    await setDoc(doc(db, 'spentIdentities/s1'), { expireAt: NOW });
    await setDoc(doc(db, 'rateLimits/d_dave'), { count: 1 });
  });
});

function as(deviceId: string, memberId: number, claims: Record<string, unknown> = {}) {
  return env.authenticatedContext(deviceId, { kind: 'device', memberId, auth_time: NOW - 60, ...claims }).firestore();
}

describe('a device', () => {
  test('reads itself and its inbox', async () => {
    const db = as('d_dave', 7);

    await assertSucceeds(getDoc(doc(db, 'devices/d_dave')));
    await assertSucceeds(getDoc(doc(db, 'devices/d_dave/inbox/m1')));
    await assertSucceeds(getDocs(collection(db, 'devices/d_dave/inbox')));
  });

  test('cannot read another device or its inbox', async () => {
    const db = as('d_dave', 7);

    await assertFails(getDoc(doc(db, 'devices/d_sue')));
    await assertFails(getDocs(collection(db, 'devices/d_sue/inbox')));
    await assertFails(getDocs(collection(db, 'devices')));
  });

  test('may change only its housekeeping', async () => {
    const db = as('d_dave', 7);

    await assertSucceeds(updateDoc(doc(db, 'devices/d_dave'), { pushToken: 'new', keyFault: true, lastSeenAt: NOW }));

    for (const change of [{ status: 'revoked' }, { memberId: 8 }, { kemPublicKey: 'other' }, { signingPublicKey: 'other' }, { tokensValidAfter: 1 }]) {
      await assertFails(updateDoc(doc(db, 'devices/d_dave'), change));
    }
  });

  test('cannot write to its inbox, or create a device or a message', async () => {
    const db = as('d_dave', 7);

    await assertFails(setDoc(doc(db, 'devices/d_dave/inbox/m2'), { v: 1, c: 'c', p: 'p' }));
    await assertFails(setDoc(doc(db, 'devices/d_new'), { memberId: 7, status: 'live' }));
    await assertFails(setDoc(doc(db, 'messages/m2'), { senderMemberId: 7 }));
  });
});

describe('cutting a device off', () => {
  test('a revoked device reads nothing, with a token that has not expired', async () => {
    const db = as('d_gone', 7);

    await assertFails(getDoc(doc(db, 'devices/d_gone')));
    await assertFails(getDocs(collection(db, 'devices/d_gone/inbox')));
    await assertFails(updateDoc(doc(db, 'devices/d_gone'), { pushToken: 'new' }));
  });

  test('after a takeover the old phone reads nothing, and the new one does', async () => {
    await assertFails(getDoc(doc(as('d_moved', 7, { auth_time: NOW - 1 }), 'devices/d_moved')));
    await assertSucceeds(getDoc(doc(as('d_moved', 7, { auth_time: NOW + 1 }), 'devices/d_moved')));
  });
});

describe('who else is refused', () => {
  test('nobody signed in reads anything', async () => {
    const db = env.unauthenticatedContext().firestore();

    await assertFails(getDoc(doc(db, 'devices/d_dave')));
    await assertFails(getDoc(doc(db, 'messages/m1')));
  });

  test('a signed-in identity that is not a device reads nothing', async () => {
    const db = env.authenticatedContext('d_dave', { memberId: 7, auth_time: NOW }).firestore();

    await assertFails(getDoc(doc(db, 'devices/d_dave')));
  });

  test('a device-shaped token with no device reads nothing', async () => {
    await assertFails(getDoc(doc(as('d_nobody', 7), 'devices/d_nobody')));
  });

  test('nothing private can be read or written by a device', async () => {
    const db = as('d_dave', 7);

    await assertFails(getDoc(doc(db, 'config/messaging')));
    await assertFails(getDoc(doc(db, 'spentIdentities/s1')));
    await assertFails(getDoc(doc(db, 'rateLimits/d_dave')));
    await assertFails(setDoc(doc(db, 'rateLimits/d_dave'), { count: 0 }));
    await assertFails(setDoc(doc(db, 'config/messaging'), { retentionDays: 0 }));
  });
});

describe('the record of device changes', () => {
  beforeEach(async () => {
    await env.withSecurityRulesDisabled(async (context) => {
      const entry = (memberId: number, deviceId: string) => ({
        memberId,
        deviceId,
        kind: 'enrol',
        actor: 'member',
        at: Timestamp.now(),
      });

      await setDoc(doc(context.firestore(), 'deviceEvents/e1'), entry(7, 'd_dave'));
      await setDoc(doc(context.firestore(), 'deviceEvents/e2'), entry(8, 'd_sue'));
      await setDoc(doc(context.firestore(), 'deviceEvents/e3'), entry(7, 'd_other'));
    });
  });

  /** The query Link's device history makes. */
  const history = (db: ReturnType<typeof as>, memberId: number) =>
    getDocs(query(collection(db, 'deviceEvents'), where('memberId', '==', memberId), orderBy('at', 'desc'), limit(50)));

  test("a live device reads its own member's entries, including another phone's", async () => {
    const db = as('d_dave', 7);

    await assertSucceeds(getDoc(doc(db, 'deviceEvents/e1')));
    await assertSucceeds(getDoc(doc(db, 'deviceEvents/e3')));
    await assertSucceeds(history(db, 7));
  });

  test("it can't read another member's, or list without asking for its own member", async () => {
    const db = as('d_dave', 7);

    await assertFails(getDoc(doc(db, 'deviceEvents/e2')));
    await assertFails(history(db, 8));
    await assertFails(getDocs(collection(db, 'deviceEvents')));
    await assertFails(getDocs(query(collection(db, 'deviceEvents'), orderBy('at', 'desc'), limit(50))));
  });

  test.each([
    ["the member's own live device", () => as('d_dave', 7)],
    ['another live device', () => as('d_sue', 8)],
  ])('%s still cannot change it', async (_who, client) => {
    const db = client();

    await assertFails(setDoc(doc(db, 'deviceEvents/e9'), { memberId: 7, kind: 'enrol' }));
    await assertFails(updateDoc(doc(db, 'deviceEvents/e1'), { kind: 'signOut' }));
    await assertFails(deleteDoc(doc(db, 'deviceEvents/e1')));
  });

  test.each([
    ['a revoked device', () => as('d_gone', 7)],
    ['a device that has been taken over', () => as('d_moved', 7)],
    ['a signed-in identity that is not a device', () => env.authenticatedContext('pw_7', { identity: 'password', memberId: 7, auth_time: NOW }).firestore()],
    ['nobody signed in', () => env.unauthenticatedContext().firestore()],
  ])('%s can neither read nor change it', async (_who, client) => {
    const db = client();

    await assertFails(getDoc(doc(db, 'deviceEvents/e1')));
    await assertFails(getDocs(collection(db, 'deviceEvents')));
    await assertFails(getDocs(query(collection(db, 'deviceEvents'), where('memberId', '==', 7))));
    await assertFails(setDoc(doc(db, 'deviceEvents/e9'), { memberId: 7, kind: 'enrol' }));
    await assertFails(updateDoc(doc(db, 'deviceEvents/e1'), { kind: 'signOut' }));
    await assertFails(deleteDoc(doc(db, 'deviceEvents/e1')));
  });
});

describe('who has joined Link', () => {
  beforeEach(async () => {
    await env.withSecurityRulesDisabled(async (context) => {
      await setDoc(doc(context.firestore(), 'fellows/8'), { memberId: 8, joinedAt: Timestamp.now(), welcome: true });
      await setDoc(doc(context.firestore(), 'fellows/9'), { memberId: 9, joinedAt: Timestamp.now(), welcome: false });
    });
  });

  /** The query Link's welcome cards make. */
  const recent = (db: ReturnType<typeof as>) =>
    getDocs(query(collection(db, 'fellows'), where('welcome', '==', true), orderBy('joinedAt', 'desc'), limit(20)));

  test("any live device reads it, other members' entries included", async () => {
    const db = as('d_dave', 7);

    await assertSucceeds(getDoc(doc(db, 'fellows/8')));
    await assertSucceeds(recent(db));
  });

  test.each([
    ['a live device', () => as('d_dave', 7)],
    ['the member it is about', () => as('d_sue', 8)],
  ])('%s cannot change it', async (_who, client) => {
    const db = client();

    await assertFails(setDoc(doc(db, 'fellows/7'), { memberId: 7, joinedAt: Timestamp.now(), welcome: true }));
    await assertFails(updateDoc(doc(db, 'fellows/8'), { welcome: false }));
    await assertFails(deleteDoc(doc(db, 'fellows/8')));
  });

  test.each([
    ['a revoked device', () => as('d_gone', 7)],
    ['a device that has been taken over', () => as('d_moved', 7)],
    ['a signed-in identity that is not a device', () => env.authenticatedContext('pw_7', { identity: 'password', memberId: 7, auth_time: NOW }).firestore()],
    ['nobody signed in', () => env.unauthenticatedContext().firestore()],
  ])('%s cannot read it', async (_who, client) => {
    const db = client();

    await assertFails(getDoc(doc(db, 'fellows/8')));
    await assertFails(recent(db));
  });
});

describe('messages and receipts', () => {
  test('a sender reads their own, and nobody else does', async () => {
    await assertSucceeds(getDoc(doc(as('d_sue', 8), 'messages/m1')));
    await assertSucceeds(getDocs(query(collection(as('d_sue', 8), 'messages'), where('senderMemberId', '==', 8))));
    await assertFails(getDoc(doc(as('d_dave', 7), 'messages/m1')));
    await assertFails(getDocs(collection(as('d_sue', 8), 'messages')));
  });

  test("the queries Link's poll makes are allowed", async () => {
    await assertSucceeds(
      getDocs(query(collection(as('d_dave', 7), 'devices/d_dave/inbox'), where('seq', '>', 0), orderBy('seq'), limit(200))),
    );

    const sentSince = (device: string, memberId: number, asked: number) =>
      getDocs(
        query(
          collection(as(device, memberId), 'messages'),
          where('senderMemberId', '==', asked),
          where(documentId(), '>=', 'm1'),
          orderBy(documentId()),
          limit(400),
        ),
      );

    await assertSucceeds(sentSince('d_sue', 8, 8));
    await assertFails(sentSince('d_dave', 7, 8));
  });

  test('a receipt for a message already swept is refused', async () => {
    await assertFails(setDoc(doc(as('d_dave', 7), 'messages/swept/receipts/7'), { receivedAt: Timestamp.now() }));
  });

  test('a recipient writes their own receipt', async () => {
    const receipt = doc(as('d_dave', 7), 'messages/m1/receipts/7');

    await assertSucceeds(setDoc(receipt, { receivedAt: Timestamp.now() }));
    await assertSucceeds(updateDoc(receipt, { readAt: Timestamp.now() }));
  });

  test('nobody writes a receipt for somebody else, or for a message not addressed to them', async () => {
    await assertFails(setDoc(doc(as('d_dave', 7), 'messages/m1/receipts/8'), { receivedAt: Timestamp.now() }));
    await assertFails(setDoc(doc(as('d_sue', 8), 'messages/m1/receipts/8'), { receivedAt: Timestamp.now() }));
  });

  test('a receipt carries only its two times', async () => {
    await assertFails(setDoc(doc(as('d_dave', 7), 'messages/m1/receipts/7'), { receivedAt: Timestamp.now(), extra: 'x' }));
  });

  test.each([
    ['a number', NOW],
    ['a string', 'yesterday'],
    ['null', null],
  ])('a time is a timestamp, not %s', async (_name, value) => {
    await assertFails(setDoc(doc(as('d_dave', 7), 'messages/m1/receipts/7'), { receivedAt: value }));
    await assertFails(setDoc(doc(as('d_dave', 7), 'messages/m1/receipts/7'), { readAt: value }));
  });

  test('a time once set is neither cleared nor moved', async () => {
    const receipt = doc(as('d_dave', 7), 'messages/m1/receipts/7');
    const first = Timestamp.fromMillis(Date.now() - 60000);

    await assertSucceeds(setDoc(receipt, { receivedAt: first, readAt: first }));

    await assertFails(updateDoc(receipt, { readAt: null }));
    await assertFails(updateDoc(receipt, { readAt: deleteField() }));
    await assertFails(updateDoc(receipt, { readAt: Timestamp.now() }));
    await assertFails(setDoc(receipt, { receivedAt: first }));
    await assertSucceeds(updateDoc(receipt, { readAt: first }));
  });

  test('a phone cannot touch what the counts have tallied', async () => {
    await env.withSecurityRulesDisabled(async (context) => {
      await setDoc(doc(context.firestore(), 'messages/m1/tallies/7'), { received: true });
    });

    await assertFails(getDoc(doc(as('d_dave', 7), 'messages/m1/tallies/7')));
    await assertFails(setDoc(doc(as('d_dave', 7), 'messages/m1/tallies/7'), { received: false }));
  });

  test('a revoked device cannot write a receipt', async () => {
    await assertFails(setDoc(doc(as('d_gone', 7), 'messages/m1/receipts/7'), { receivedAt: Timestamp.now() }));
  });

  test('a phone cannot read receipts or change the counts', async () => {
    await assertFails(getDoc(doc(as('d_sue', 8), 'messages/m1/receipts/7')));
    await assertFails(updateDoc(doc(as('d_sue', 8), 'messages/m1'), { readCount: 99 }));
  });
});

test('the emulator is what these ran against', () => {
  expect(process.env.FIRESTORE_EMULATOR_HOST).toBeTruthy();
});
