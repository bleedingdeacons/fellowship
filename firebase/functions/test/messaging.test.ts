import { Timestamp } from 'firebase-admin/firestore';
import { beforeEach, describe, expect, test } from 'vitest';
import { adminRemove, adminResolve, adminRevoke, adminRevokeMember, adminSend, adminSetRetention } from '../src/admin';
import { countReceipt, pushInboxEntry, sweep } from '../src/background';
import type { Caller, Deps } from '../src/deps';
import { enrol } from '../src/devices';
import { overBudget } from '../src/killSwitch';
import * as messaging from '../src/messaging';
import { newMessageId } from '../src/messaging';
import {
  auth,
  db,
  deviceCaller,
  fake,
  googleCaller,
  newPhone,
  unityCaller,
  reasonOf,
  resetEmulators,
  sign,
  userExists,
  withAudience,
  withMember,
} from './support';

beforeEach(resetEmulators);

type Data = Record<string, unknown>;

// Each with what Fellowship's /attest/audience would have answered the phone.
const resolveAudience = (deps: Deps, caller: Caller | undefined, data: Data) =>
  messaging.resolveAudience(deps, caller, withAudience(deps, caller, data));
const sendMessage = (deps: Deps, caller: Caller | undefined, data: Data) =>
  messaging.sendMessage(deps, caller, withAudience(deps, caller, data));

async function deviceFor(deps: Deps, memberId: number, pushToken?: string): Promise<string> {
  const caller = await unityCaller(memberId);
  const { deviceId } = await enrol(deps, caller, withMember(deps, caller, {
    ...newPhone().keys,
    platform: 'android',
    pushToken,
  }));

  return deviceId;
}

const envelope = (deviceId: string) => ({ deviceId, v: 1, c: 'x-wing', p: 'sealed-payload' });

describe('working out who a message reaches', () => {
  test('answers the live devices, with their keys', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);

    const answer = await resolveAudience(deps, deviceCaller(sender, 7), { memberIds: [8] });

    expect(answer.devices.map((device) => device.deviceId)).toEqual([sue]);
    expect(answer.devices[0].kemPublicKey).toHaveLength(1624);
    expect(answer.members).toBe(1);
    expect(answer.reachable).toBe(1);
  });

  test('counts a member with no device as unreachable', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    await deviceFor(deps, 8);

    const answer = await resolveAudience(deps, deviceCaller(sender, 7), { memberIds: [8, 10] });

    expect(answer.members).toBe(2);
    expect(answer.reachable).toBe(1);
  });

  test('every phone a member has is included, and a revoked one is not', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const phone = await deviceFor(deps, 8);
    const tablet = await deviceFor(deps, 8);
    const old = await deviceFor(deps, 8);
    await adminRevoke(deps, { deviceId: old });

    const answer = await resolveAudience(deps, deviceCaller(sender, 7), { memberIds: [8] });

    expect(answer.devices.map((device) => device.deviceId).sort()).toEqual([phone, tablet].sort());
  });

  test('only what Fellowship signed counts, whatever else a phone sends', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    await deviceFor(deps, 8);
    await deviceFor(deps, 10);
    const attestation = sign({ kind: 'audience', sub: sender, senderMemberId: 7, memberIds: [8], audience: 'members' });

    const answer = await resolveAudience(deps, deviceCaller(sender, 7), {
      attestation,
      memberIds: [8, 10],
      everyone: true,
      senderMemberId: 8,
    });

    expect(answer.members).toBe(1);
    expect(answer.devices.map((device) => device.memberId)).toEqual([8]);
  });

  test('a phone with no statement, or a forged one, is refused', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const forged = sign({ kind: 'audience', sub: sender, senderMemberId: 7, memberIds: [8], audience: 'members' }, { key: 'forged' });

    expect(await reasonOf(messaging.resolveAudience(deps, deviceCaller(sender, 7), { memberIds: [8] })))
      .toBe('fellowship_bad_attestation');
    expect(await reasonOf(resolveAudience(deps, deviceCaller(sender, 7), { attestation: forged })))
      .toBe('fellowship_bad_attestation');
  });

  test('a statement signed for another device, or another member, is refused', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const other = await deviceFor(deps, 10);
    const forOther = sign({ kind: 'audience', sub: other, senderMemberId: 10, memberIds: [8], audience: 'members' });
    const asSomebodyElse = sign({ kind: 'audience', sub: sender, senderMemberId: 10, memberIds: [8], audience: 'members' });

    expect(await reasonOf(resolveAudience(deps, deviceCaller(sender, 7), { attestation: forOther })))
      .toBe('fellowship_bad_attestation');
    expect(await reasonOf(resolveAudience(deps, deviceCaller(sender, 7), { attestation: asSomebodyElse })))
      .toBe('fellowship_bad_attestation');
  });

  test('a refused send spends nothing from the allowance', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);

    await reasonOf(messaging.sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), envelopes: [] }));

    expect((await db.collection('rateLimits').doc(sender).get()).exists).toBe(false);
  });

  test('more members than one query can hold are all found', async () => {
    const { deps } = fake({ admitted: Array.from({ length: 35 }, (_, i) => i + 100) });
    const sender = await deviceFor(deps, 100);
    await deviceFor(deps, 134);

    const answer = await resolveAudience(deps, deviceCaller(sender, 100), {
      memberIds: Array.from({ length: 35 }, (_, i) => i + 100),
    });

    expect(answer.members).toBe(34);
    expect(answer.reachable).toBe(1);
  });
});

describe('sending', () => {
  test('each device gets its envelope, and the server records who sent it', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);

    const { id } = await sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), memberIds: [8], envelopes: [envelope(sue)] });

    const entry = await db.collection('devices').doc(sue).collection('inbox').doc(String(id)).get();
    expect(entry.data()).toMatchObject({ v: envelope(sue).v, c: envelope(sue).c, p: envelope(sue).p });
    expect(entry.get('senderMemberId')).toBe(7);

    const message = await db.collection('messages').doc(String(id)).get();
    expect(message.get('recipientMemberIds')).toEqual([8]);
    expect(message.get('receivedCount')).toBe(0);
  });

  test('an id is a growing number, in the shape Link already uses', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);

    const first = await sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), memberIds: [8], envelopes: [envelope(sue)] });
    const entry = await db.collection('devices').doc(sue).collection('inbox').doc(String(first.id)).get();

    expect(Number.isSafeInteger(first.id)).toBe(true);
    expect(entry.get('seq')).toBe(first.id);
    expect(first.createdAt).toBeGreaterThan(0);

    // Well above anything Fellowship ever issued, so existing poll marks carry across.
    expect(first.id).toBeGreaterThan(1e12);

    await new Promise((resolve) => setTimeout(resolve, 5));

    const second = await sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), memberIds: [8], envelopes: [envelope(sue)] });

    expect(second.id).toBeGreaterThan(first.id);
  });

  test('resolving an audience issues the id to seal in', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);

    const answer = await resolveAudience(deps, deviceCaller(sender, 7), { memberIds: [8] });
    const { id } = await sendMessage(deps, deviceCaller(sender, 7), {
      id: answer.id,
      memberIds: [8],
      envelopes: [envelope(sue)],
    });

    expect(id).toBe(answer.id);
  });

  test.each([
    ['missing', undefined],
    ['not a number', '123'],
    ['from long ago', Date.UTC(2020, 0, 1) * 1024],
    ['from the future', (Date.now() + 86400000) * 1024],
    ['not whole', 1.5],
  ])('an id that is %s is refused', async (_name, id) => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);

    expect(await reasonOf(sendMessage(deps, deviceCaller(sender, 7), { id, memberIds: [8], envelopes: [envelope(sue)] })))
      .toBe('fellowship_bad_message_id');
    expect((await db.collection('messages').get()).size).toBe(0);
  });

  test('an id already taken means sealing again', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);
    const id = newMessageId(Date.now());

    await sendMessage(deps, deviceCaller(sender, 7), { id, memberIds: [8], envelopes: [envelope(sue)] });

    expect(await reasonOf(sendMessage(deps, deviceCaller(sender, 7), { id, memberIds: [8], envelopes: [envelope(sue)] })))
      .toBe('fellowship_stale_audience');
  });

  test('ids stay safe for a very long time', () => {
    expect(Number.isSafeInteger(newMessageId(Date.UTC(2200, 0, 1)))).toBe(true);
  });

  test('a client cannot claim to be somebody else', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);

    const { id } = await sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()),
      senderMemberId: 10,
      memberIds: [8],
      envelopes: [envelope(sue)],
    });

    expect((await db.collection('messages').doc(String(id)).get()).get('senderMemberId')).toBe(7);
  });

  test.each([
    ['leaves a device out', (sue: string, _other: string) => [envelope(sue)]],
    ['adds a device', (sue: string, other: string) => [envelope(sue), envelope(other), envelope('d_intruder')]],
    ['names a device twice', (sue: string, _other: string) => [envelope(sue), envelope(sue)]],
  ])('a client that %s is told the audience is stale', async (_name, envelopes) => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);
    const other = await deviceFor(deps, 8);

    expect(await reasonOf(sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()),
      memberIds: [8],
      envelopes: envelopes(sue, other),
    }))).toBe('fellowship_stale_audience');
    expect((await db.collection('messages').get()).size).toBe(0);
  });

  test('nobody with Link means nothing is sent', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);

    expect(await reasonOf(sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), memberIds: [8], envelopes: [envelope('d_x')] })))
      .toBe('fellowship_no_reachable_members');
  });

  test.each([
    ['none', []],
    ['not a list', 'nonsense'],
    ['missing a part', [{ deviceId: 'd_x', v: 1, p: 'p' }]],
    ['a path for a device', [{ deviceId: 'a/b', v: 1, c: 'c', p: 'p' }]],
    ['another version', [{ deviceId: 'd_x', v: 2, c: 'c', p: 'p' }]],
    ['the old format', [{ deviceId: 'd_x', k: 'k', p: 'p' }]],
    ['too big', [{ deviceId: 'd_x', v: 1, c: 'c', p: 'p'.repeat(64 * 1024) }]],
  ])('envelopes that are %s are refused', async (_name, envelopes) => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    await deviceFor(deps, 8);

    expect(await reasonOf(sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), memberIds: [8], envelopes })))
      .toBe('fellowship_bad_envelope');
  });

  test('a revoked device cannot send', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    await adminRevoke(deps, { deviceId: sender });

    expect(await reasonOf(sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()), memberIds: [8], envelopes: [] })))
      .toBe('fellowship_unauthenticated');
  });

  test('a twenty-first send in the window is refused', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);
    const caller = deviceCaller(sender, 7);

    for (let i = 0; i < 20; i++) {
      await sendMessage(deps, caller, { id: newMessageId(Date.now()), memberIds: [8], envelopes: [envelope(sue)] });
    }

    expect(await reasonOf(sendMessage(deps, caller, { id: newMessageId(Date.now()), memberIds: [8], envelopes: [envelope(sue)] })))
      .toBe('fellowship_rate_limited');
  });

  test('nothing readable reaches Firestore or Firebase Auth', async () => {
    const { deps } = fake();
    const sender = await deviceFor(deps, 7);
    const google = await googleCaller('sue@example.org', {});
    const { deviceId: sue } = await enrol(deps, google, withMember(deps, google, { ...newPhone().keys, platform: 'android', label: 'Pixel' }));

    await sendMessage(deps, deviceCaller(sender, 7), { id: newMessageId(Date.now()),
      memberIds: [8],
      committees: ['public-information'],
      envelopes: [envelope(sue)],
    });

    const stored: unknown[] = [];
    for (const collection of ['devices', 'messages', 'spentIdentities', 'rateLimits']) {
      for (const doc of (await db.collection(collection).get()).docs) {
        stored.push(doc.data());
      }
    }
    stored.push((await db.collection('devices').doc(sue).collection('inbox').get()).docs.map((doc) => doc.data()));

    const everything = JSON.stringify(stored);

    expect(everything).not.toContain('example.org');
    expect(everything).not.toContain('public-information');
    expect((await auth.listUsers()).users.filter((user) => user.email !== undefined)).toEqual([]);
  });
});

describe('the admin screens', () => {
  test('Compose can resolve and send to everyone', async () => {
    const { deps } = fake();
    const dave = await deviceFor(deps, 7);
    const sue = await deviceFor(deps, 8);
    const everyone = { memberIds: [7, 8, 10], audience: 'everyone' };

    const answer = await adminResolve(deps, everyone);
    expect(answer.members).toBe(3);
    expect(answer.reachable).toBe(2);

    const { id } = await adminSend(deps, { ...everyone, id: newMessageId(Date.now()), envelopes: [envelope(dave), envelope(sue)] });
    const message = await db.collection('messages').doc(String(id)).get();
    expect(message.get('senderMemberId')).toBe(0);
    expect(message.get('audience')).toBe('everyone');
  });

  test.each([
    ['no members', { audience: 'members' }, 'fellowship_no_recipients'],
    ['an empty list', { memberIds: [], audience: 'members' }, 'fellowship_no_recipients'],
    ['ids that are not ids', { memberIds: ['7'], audience: 'members' }, 'fellowship_no_recipients'],
    ['no kind of audience', { memberIds: [7] }, 'fellowship_no_audience'],
    ['everyone asked for the old way', { everyone: true }, 'fellowship_no_recipients'],
  ])('Compose with %s is refused', async (_name, data, reason) => {
    const { deps } = fake();

    expect(await reasonOf(adminResolve(deps, data))).toBe(reason);
  });

  test('revoking a member reaches all their live devices and keeps the rows', async () => {
    const { deps } = fake();
    const one = await deviceFor(deps, 8);
    const two = await deviceFor(deps, 8);
    const other = await deviceFor(deps, 7);

    await adminRevokeMember(deps, { memberId: 8 });

    expect((await db.collection('devices').doc(one).get()).get('status')).toBe('revoked');
    expect((await db.collection('devices').doc(two).get()).get('status')).toBe('revoked');
    expect((await db.collection('devices').doc(other).get()).get('status')).toBe('live');
  });

  test('erasure removes the devices altogether', async () => {
    const { deps } = fake();
    const one = await deviceFor(deps, 8);

    await adminRevokeMember(deps, { memberId: 8, remove: true });

    expect((await db.collection('devices').doc(one).get()).exists).toBe(false);
  });

  test('remove takes the row, and a bad id is refused', async () => {
    const { deps } = fake();
    const one = await deviceFor(deps, 8);

    await adminRemove(deps, { deviceId: one });

    expect((await db.collection('devices').doc(one).get()).exists).toBe(false);
    expect(await reasonOf(adminRemove(deps, { deviceId: 'a/b' }))).toBe('fellowship_bad_request');
    expect(await reasonOf(adminRevokeMember(deps, { memberId: 'x' }))).toBe('fellowship_bad_request');
  });
});

describe('pushing', () => {
  const entry = { c: 'x-wing', p: 'sealed-payload', senderMemberId: 7 };

  test('a push carries only what is sealed, plus opaque ids', async () => {
    const { deps, pushes } = fake();
    const sue = await deviceFor(deps, 8, 'push-token');

    await pushInboxEntry(deps, sue, 'm1', entry);

    expect(pushes[0].token).toBe('push-token');
    expect(pushes[0].data).toEqual({ v: '1', id: 'm1', s: '7', c: 'x-wing', p: 'sealed-payload' });
    expect(Object.keys(pushes[0])).not.toContain('notification');
  });

  test('an envelope too big for a push is left for the phone to fetch', async () => {
    const { deps, pushes } = fake();
    const sue = await deviceFor(deps, 8, 'push-token');

    await pushInboxEntry(deps, sue, 'm1', { ...entry, p: 'p'.repeat(3500) });

    expect(pushes[0].data).toEqual({ v: '1', id: 'm1', s: '7' });
  });

  test('the biggest push leaves room in 4KB for what goes round it on an iPhone', async () => {
    const { deps, pushes } = fake();
    const sue = await deviceFor(deps, 8, 'push-token');

    await pushInboxEntry(deps, sue, '1837075327412518', { ...entry, p: 'p'.repeat(3500 - entry.c.length) });

    const { payload } = pushes[0].apns as { payload: unknown };
    expect(pushes[0].data).toHaveProperty('p');
    expect(JSON.stringify(payload).length).toBeLessThan(3700);
  });

  test('a device with no token is left to poll', async () => {
    const { deps, pushes } = fake();
    const sue = await deviceFor(deps, 8);

    await pushInboxEntry(deps, sue, 'm1', entry);

    expect(pushes).toEqual([]);
  });

  test('a token FCM no longer recognises is cleared', async () => {
    const { deps } = fake({ pushError: 'messaging/registration-token-not-registered' });
    const sue = await deviceFor(deps, 8, 'push-token');

    await pushInboxEntry(deps, sue, 'm1', entry);

    expect((await db.collection('devices').doc(sue).get()).get('pushToken')).toBeNull();
  });

  test('any other failure keeps the token and does not throw', async () => {
    const { deps } = fake({ pushError: 'messaging/internal-error' });
    const sue = await deviceFor(deps, 8, 'push-token');

    await pushInboxEntry(deps, sue, 'm1', entry);

    expect((await db.collection('devices').doc(sue).get()).get('pushToken')).toBe('push-token');
  });
});

describe('receipts', () => {
  async function counts(steps: [object | undefined, object | undefined][], tallied?: object) {
    const { deps } = fake();
    const ref = db.collection('messages').doc('m1');
    await ref.set({ receivedCount: 0, readCount: 0 });

    if (tallied !== undefined) {
      await ref.collection('tallies').doc('7').set(tallied);
    }

    for (const [before, after] of steps) {
      await countReceipt(deps, 'm1', '7', before, after);
    }

    const message = await ref.get();

    return [message.get('receivedCount'), message.get('readCount')];
  }

  test.each([
    ['first received', [[undefined, { receivedAt: 1 }]], [1, 0]],
    ['read without a received first', [[undefined, { readAt: 1 }]], [1, 1]],
    ['read after received', [[undefined, { receivedAt: 1 }], [{ receivedAt: 1 }, { receivedAt: 1, readAt: 2 }]], [1, 1]],
    ['written again', [[undefined, { receivedAt: 1, readAt: 2 }], [{ receivedAt: 1, readAt: 2 }, { receivedAt: 1, readAt: 3 }]], [1, 1]],
    ['deleted', [[{ receivedAt: 1 }, undefined]], [0, 0]],
    ['the same write delivered twice', [[undefined, { readAt: 1 }], [undefined, { readAt: 1 }]], [1, 1]],
    [
      'cleared and set again, over and over',
      [
        [undefined, { receivedAt: 1, readAt: 1 }],
        [{ receivedAt: 1, readAt: 1 }, { receivedAt: null, readAt: null }],
        [{ receivedAt: null, readAt: null }, { receivedAt: 2, readAt: 2 }],
        [{ receivedAt: 2, readAt: 2 }, { receivedAt: null, readAt: null }],
        [{ receivedAt: null, readAt: null }, { receivedAt: 3, readAt: 3 }],
      ],
      [1, 1],
    ],
  ] as [string, [object | undefined, object | undefined][], number[]][])('%s', async (_name, steps, expected) => {
    expect(await counts(steps)).toEqual(expected);
  });

  test('a receipt counted before tallies existed is not counted again', async () => {
    // Received was counted by the old trigger, which kept no tally.
    expect(await counts([[{ receivedAt: 1 }, { receivedAt: 1, readAt: 2 }]])).toEqual([0, 1]);

    const tally = await db.collection('messages').doc('m1').collection('tallies').doc('7').get();
    expect(tally.data()).toEqual({ received: true, read: true });
  });

  test('a receipt for a message already swept is let go', async () => {
    const { deps } = fake();

    await countReceipt(deps, 'gone', '7', undefined, { receivedAt: 1 });

    expect((await db.collection('messages').doc('gone').collection('tallies').get()).size).toBe(0);
  });
});

describe('the retention sweep', () => {
  const daysAgo = (days: number) => Timestamp.fromMillis(Date.now() - days * 86400000);

  test('removes what has passed the window, and keeps the rest', async () => {
    const { deps } = fake();
    await db.collection('config').doc('messaging').set({ retentionDays: 180 });
    const inbox = db.collection('devices').doc('d_1').collection('inbox');
    await inbox.doc('old').set({ createdAt: daysAgo(200) });
    await inbox.doc('new').set({ createdAt: daysAgo(10) });
    await db.collection('messages').doc('old').set({ createdAt: daysAgo(200) });
    await db.collection('messages').doc('old').collection('receipts').doc('8').set({ receivedAt: 1 });
    await db.collection('messages').doc('new').set({ createdAt: daysAgo(10) });

    await sweep(deps);

    expect((await inbox.get()).docs.map((doc) => doc.id)).toEqual(['new']);
    expect((await db.collection('messages').get()).docs.map((doc) => doc.id)).toEqual(['new']);
    expect((await db.collection('messages').doc('old').collection('receipts').get()).size).toBe(0);
  });

  test.each([
    ['no window set', undefined],
    ['a window of zero', { retentionDays: 0 }],
  ])('%s keeps messages indefinitely', async (_name, config) => {
    const { deps } = fake();
    if (config !== undefined) {
      await db.collection('config').doc('messaging').set(config);
    }
    await db.collection('messages').doc('old').set({ createdAt: daysAgo(4000) });

    await sweep(deps);

    expect((await db.collection('messages').doc('old').get()).exists).toBe(true);
  });

  test('is told its window by Fellowship', async () => {
    const { deps } = fake();
    await db.collection('config').doc('messaging').set({ retentionDays: 180, other: 'kept' });

    await adminSetRetention(deps, { retentionDays: 45 });

    expect((await db.collection('config').doc('messaging').get()).data()).toEqual({ retentionDays: 45, other: 'kept' });
  });

  test('can be told to keep messages for ever', async () => {
    const { deps } = fake();

    await adminSetRetention(deps, { retentionDays: 0 });

    expect((await db.collection('config').doc('messaging').get()).get('retentionDays')).toBe(0);
  });

  test.each([
    ['nothing', undefined],
    ['a negative window', -1],
    ['part of a day', 1.5],
    ['a string', '45'],
  ])('refuses %s as a window', async (_name, retentionDays) => {
    const { deps } = fake();

    expect(await reasonOf(adminSetRetention(deps, { retentionDays }))).toBe('fellowship_bad_request');
    expect((await db.collection('config').doc('messaging').get()).exists).toBe(false);
  });

  test('forgets spent sign-ins once they have expired', async () => {
    const { deps } = fake();
    const now = Math.floor(Date.now() / 1000);
    await db.collection('spentIdentities').doc('old').set({ expireAt: now - 10 });
    await db.collection('spentIdentities').doc('new').set({ expireAt: now + 1000 });

    await sweep(deps);

    expect((await db.collection('spentIdentities').get()).docs.map((doc) => doc.id)).toEqual(['new']);
  });
});

describe('sweeping up sign-ins that came to nothing', () => {
  const DAY = 86400000;
  const later = (deps: Deps, days: number): Deps => ({ ...deps, now: () => Date.now() + days * DAY });

  test.each([
    ['Google', () => googleCaller('stranger@example.org')],
    ['a Unity password', () => unityCaller(8)],
  ])('deletes one with %s, a day after it', async (_name, signIn) => {
    const { deps } = fake();
    const { uid } = await signIn();

    await sweep(later(deps, 0.9));
    expect(await userExists(uid)).toBe(true);

    await sweep(later(deps, 1.1));
    expect(await userExists(uid)).toBe(false);
  });

  test('never touches a phone', async () => {
    const { deps } = fake();
    await auth.createUser({ uid: 'd_1' });
    await auth.createUser({ uid: 'phone' });
    await auth.setCustomUserClaims('phone', { memberId: 7, kind: 'device' });

    await sweep(later(deps, 400));

    expect(await userExists('d_1')).toBe(true);
    expect(await userExists('phone')).toBe(true);
  });

  test('counts from the last sign-in, not the first', async () => {
    const { deps } = fake();
    const metadata = {
      creationTime: new Date(Date.now() - 30 * DAY).toUTCString(),
      lastSignInTime: new Date().toUTCString(),
    };
    const deleted: string[] = [];
    const stub = {
      listUsers: async () => ({ users: [{ uid: 'back', metadata }, { uid: 'gone', metadata: { ...metadata, lastSignInTime: null } }] }),
      deleteUsers: async (uids: string[]) => {
        deleted.push(...uids);

        return { successCount: uids.length, failureCount: 0, errors: [] };
      },
    } as unknown as Deps['auth'];

    await sweep({ ...deps, auth: stub });

    expect(deleted).toEqual(['gone']);
  });

  test('reads every page before deleting any', async () => {
    const { deps } = fake();
    const metadata = { creationTime: new Date(Date.now() - 30 * DAY).toUTCString(), lastSignInTime: null };
    const calls: string[] = [];
    const stub = {
      listUsers: async (_max: number, page?: string) => {
        calls.push(`list ${page ?? 'first'}`);

        return page === undefined
          ? { users: [{ uid: 'a', metadata }], pageToken: 'second' }
          : { users: [{ uid: 'b', metadata }] };
      },
      deleteUsers: async (uids: string[]) => {
        calls.push(`delete ${uids.join()}`);

        return { successCount: 1, failureCount: 1, errors: [] };
      },
    } as unknown as Deps['auth'];

    await sweep({ ...deps, auth: stub });

    expect(calls).toEqual(['list first', 'list second', 'delete a,b']);
  });
});

describe('the kill switch', () => {
  test.each([
    ['at the budget', { costAmount: 5, budgetAmount: 5 }, true],
    ['past the budget', { costAmount: 7.5, budgetAmount: 5 }, true],
    ['under the budget', { costAmount: 4.99, budgetAmount: 5 }, false],
    ['with a forecast only', { budgetAmount: 5, alertThresholdExceeded: 1 }, false],
    ['with no budget', { costAmount: 5, budgetAmount: 0 }, false],
    ['with nothing', {}, false],
    ['with only a test request', { check: true }, false],
  ])('%s', (_name, alert, expected) => {
    expect(overBudget(alert)).toBe(expected);
  });
});
