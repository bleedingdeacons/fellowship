import { beforeEach, describe, expect, test } from 'vitest';
import { adminRemove, adminRevoke, adminRevokeMember } from '../src/admin';
import type { Caller, Deps } from '../src/deps';
import * as devices from '../src/devices';
import { pushJoinNotice } from '../src/fellows';
import { db, fake, newPublicKey, resetEmulators, unityCaller, withMember } from './support';

beforeEach(resetEmulators);

type Data = Record<string, unknown>;

const enrol = (deps: Deps, caller: Caller | undefined, data: Data) =>
  devices.enrol(deps, caller, withMember(deps, caller, data));

/** A phone for `memberId`, enrolled with its own push token, and its id. */
async function phone(deps: Deps, memberId: number, pushToken?: string): Promise<string> {
  const { deviceId } = await enrol(deps, await unityCaller(memberId), { publicKey: newPublicKey(), platform: 'android', pushToken });

  return deviceId;
}

async function fellow(memberId: number): Promise<Data | undefined> {
  return (await db.collection('fellows').doc(String(memberId)).get()).data();
}

/** What the trigger is handed for `memberId`, and the pushes it made. */
async function noticeFor(deps: Deps, memberId: number): Promise<void> {
  await pushJoinNotice(deps, (await fellow(memberId)) ?? {});
}

describe('recording who joined', () => {
  test("a member's first phone records them as joined, to be welcomed", async () => {
    const { deps } = fake();

    await phone(deps, 7);

    expect(await fellow(7)).toMatchObject({ memberId: 7, welcome: true });
    expect((await fellow(7))?.joinedAt).toBeDefined();
  });

  test("a second phone isn't joining, and leaves the record as it was", async () => {
    const { deps } = fake();
    await phone(deps, 7);
    const first = await fellow(7);

    await phone(deps, 7);

    expect(await fellow(7)).toEqual(first);
  });

  test('a member whose phones predate the record is entered, but not welcomed', async () => {
    const { deps } = fake();
    await phone(deps, 7);
    await db.collection('fellows').doc('7').delete();

    await phone(deps, 7);

    expect(await fellow(7)).toMatchObject({ memberId: 7, welcome: false });
  });

  test("coming back after every phone was revoked or removed isn't joining again", async () => {
    const { deps } = fake();
    const revoked = await phone(deps, 7);
    const removed = await phone(deps, 7);
    await adminRevoke(deps, { deviceId: revoked });
    await adminRemove(deps, { deviceId: removed });

    await phone(deps, 7);

    expect(await fellow(7)).toMatchObject({ welcome: true });
    expect((await db.collection('fellows').get()).size).toBe(1);
  });

  test('erasure forgets that they joined; revoking their phones does not', async () => {
    const { deps } = fake();
    await phone(deps, 7);
    await phone(deps, 8);

    await adminRevokeMember(deps, { memberId: 7 });
    expect(await fellow(7)).toBeDefined();

    await adminRevokeMember(deps, { memberId: 7, remove: true });
    expect(await fellow(7)).toBeUndefined();
    expect(await fellow(8)).toBeDefined();
  });
});

describe('telling everybody else', () => {
  test("every other member's live phones are told, and none of the new member's", async () => {
    const { deps, pushes } = fake();
    await phone(deps, 8, 'sue');
    await phone(deps, 8, 'sues-tablet');
    const gone = await phone(deps, 10, 'gone');
    await adminRevoke(deps, { deviceId: gone });
    await phone(deps, 10, '');
    await phone(deps, 7, 'dave');

    pushes.length = 0;
    await noticeFor(deps, 7);

    expect(pushes.map((push) => push.token).sort()).toEqual(['sue', 'sues-tablet']);
    expect(pushes[0].data).toEqual({ v: '1', t: 'joined', m: '7' });
    expect(Object.keys(pushes[0])).not.toContain('notification');
  });

  test("an entry that isn't to be welcomed, or isn't one of ours, tells nobody", async () => {
    const { deps, pushes } = fake();
    await phone(deps, 8, 'sue');
    pushes.length = 0;

    await pushJoinNotice(deps, { memberId: 7, welcome: false });
    await pushJoinNotice(deps, { memberId: '7', welcome: true });
    await pushJoinNotice(deps, { welcome: true });

    expect(pushes).toEqual([]);
  });

  test("a token FCM no longer knows is cleared, and a failure doesn't throw", async () => {
    const forgotten = fake({ pushError: 'messaging/registration-token-not-registered' });
    const sue = await phone(forgotten.deps, 8, 'sue');
    await phone(forgotten.deps, 7);
    await noticeFor(forgotten.deps, 7);
    expect((await db.collection('devices').doc(sue).get()).get('pushToken')).toBeNull();

    await resetEmulators();

    const failing = fake({ pushError: 'messaging/internal-error' });
    const other = await phone(failing.deps, 8, 'other');
    await phone(failing.deps, 7);
    await noticeFor(failing.deps, 7);
    expect((await db.collection('devices').doc(other).get()).get('pushToken')).toBe('other');
  });
});
