import { constants, generateKeyPairSync, KeyObject, sign as rsaSign } from 'node:crypto';
import { Timestamp } from 'firebase-admin/firestore';
import { beforeEach, describe, expect, test } from 'vitest';
import { adminRemove, adminRevoke, adminRevokeMember } from '../src/admin';
import { pushDeviceNotice, sweep } from '../src/background';
import type { Caller, Deps } from '../src/deps';
import * as devices from '../src/devices';
import { signOut, takeoverStatement } from '../src/devices';
import {
  db,
  deviceCaller,
  fake,
  googleCaller,
  newPublicKey,
  reasonOf,
  resetEmulators,
  unityCaller,
  withMember,
} from './support';

beforeEach(resetEmulators);

type Data = Record<string, unknown>;

const enrol = (deps: Deps, caller: Caller | undefined, data: Data) =>
  devices.enrol(deps, caller, withMember(deps, caller, data));
const replaceKey = (deps: Deps, caller: Caller | undefined, data: Data) =>
  devices.replaceKey(deps, caller, withMember(deps, caller, data));
const takeOverDevice = (deps: Deps, caller: Caller | undefined, data: Data) =>
  devices.takeOverDevice(deps, caller, withMember(deps, caller, data));

function keyPair(): { publicKey: string; privateKey: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

  return { publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'), privateKey };
}

/** What Link sends as `keySignature`: RSA-PSS, SHA-256, salt the length of the hash. */
function signedBy(privateKey: KeyObject, statement: string): string {
  return rsaSign('sha256', Buffer.from(statement, 'utf8'), {
    key: privateKey,
    padding: constants.RSA_PKCS1_PSS_PADDING,
    saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
  }).toString('base64');
}

async function enrolled(email = 'dave@example.org') {
  const { deps } = fake();
  const key = keyPair();
  const result = await enrol(deps, await googleCaller(email), { publicKey: key.publicKey, platform: 'android', label: 'Pixel' });

  return { deps, ...key, ...result };
}

async function events(kind?: string): Promise<Data[]> {
  const all = (await db.collection('deviceEvents').get()).docs.map((doc) => doc.data());

  return kind === undefined ? all : all.filter((event) => event.kind === kind);
}

describe('each change to a device is recorded', () => {
  test('enrolling with Google', async () => {
    const { deviceId } = await enrolled();

    const [event] = await events();
    expect(event).toMatchObject({
      memberId: 7,
      deviceId,
      kind: 'enrol',
      actor: 'member',
      signInProvider: 'google.com',
      platform: 'android',
    });
    expect(event.at).toBeInstanceOf(Timestamp);
  });

  test('enrolling with a Unity password', async () => {
    const { deps } = fake();
    const { deviceId } = await enrol(deps, await unityCaller(8), { publicKey: newPublicKey(), platform: 'ios' });

    expect(await events()).toEqual([
      expect.objectContaining({ memberId: 8, deviceId, kind: 'enrol', actor: 'member', signInProvider: 'custom', platform: 'ios' }),
    ]);
  });

  test('replacing a key', async () => {
    const { deps, deviceId } = await enrolled();

    await replaceKey(deps, await unityCaller(7), { deviceId, publicKey: newPublicKey() });

    expect(await events('replaceKey')).toEqual([
      expect.objectContaining({ memberId: 7, deviceId, actor: 'member', signInProvider: 'custom', platform: 'android' }),
    ]);
  });

  test('a takeover, with what the device was before it moved', async () => {
    const { deps, deviceId, publicKey } = await enrolled();

    await takeOverDevice(deps, await googleCaller(), { deviceId, publicKey, platform: 'ios', label: 'iPhone' });

    expect(await events('takeOver')).toEqual([
      expect.objectContaining({
        memberId: 7,
        deviceId,
        actor: 'member',
        signInProvider: 'google.com',
        platform: 'ios',
        previous: { platform: 'android', label: 'Pixel' },
        keyProved: false,
      }),
    ]);
  });

  test('signing out', async () => {
    const { deps, deviceId } = await enrolled();

    await signOut(deps, deviceCaller(deviceId, 7));

    expect(await events('signOut')).toEqual([
      expect.objectContaining({ memberId: 7, deviceId, actor: 'device', signInProvider: 'custom' }),
    ]);
  });

  test('an admin revoke', async () => {
    const { deps, deviceId } = await enrolled();

    await adminRevoke(deps, { deviceId });

    expect(await events('adminRevoke')).toEqual([
      expect.objectContaining({ memberId: 7, deviceId, actor: 'site', signInProvider: null, platform: 'android' }),
    ]);
  });

  test('an admin removal, which keeps the record of the device it erased', async () => {
    const { deps, deviceId } = await enrolled();

    await adminRemove(deps, { deviceId });

    expect((await db.collection('devices').doc(deviceId).get()).exists).toBe(false);
    expect((await events()).map((event) => event.kind)).toEqual(expect.arrayContaining(['enrol', 'adminRemove']));
    expect(await events('adminRemove')).toEqual([
      expect.objectContaining({ memberId: 7, deviceId, actor: 'site', signInProvider: null }),
    ]);
  });

  test('revoking a member records each live device it cut off', async () => {
    const { deps, deviceId: first } = await enrolled();
    const { deviceId: second } = await enrol(deps, await googleCaller(), { publicKey: newPublicKey(), platform: 'ios' });
    const { deviceId: gone } = await enrol(deps, await googleCaller(), { publicKey: newPublicKey(), platform: 'ios' });
    await adminRevoke(deps, { deviceId: gone });

    await adminRevokeMember(deps, { memberId: 7 });

    const recorded = await events('adminRevokeMember');
    expect(recorded.map((event) => event.deviceId).sort()).toEqual([first, second].sort());
    expect(recorded.every((event) => event.actor === 'site' && event.memberId === 7)).toBe(true);
  });

  test('erasing a member records each device and keeps everything recorded before', async () => {
    const { deps, deviceId: first } = await enrolled();
    const { deviceId: second } = await enrol(deps, await googleCaller(), { publicKey: newPublicKey(), platform: 'ios' });

    await adminRevokeMember(deps, { memberId: 7, remove: true });

    expect((await db.collection('devices').get()).size).toBe(0);
    expect((await events('enrol')).length).toBe(2);
    expect((await events('adminRevokeMember')).map((event) => event.deviceId).sort()).toEqual([first, second].sort());
  });
});

describe('what is refused is not recorded', () => {
  test('an enrolment Fellowship would not vouch for', async () => {
    const { deps } = fake();

    await reasonOf(enrol(deps, await googleCaller('stranger@example.org'), { publicKey: newPublicKey(), platform: 'android' }));

    expect(await events()).toEqual([]);
  });

  test('an enrolment past the cap', async () => {
    const { deps } = fake();
    for (let i = 0; i < 5; i++) {
      await enrol(deps, await googleCaller(), { publicKey: newPublicKey(), platform: 'android' });
    }

    expect(await reasonOf(enrol(deps, await googleCaller(), { publicKey: newPublicKey(), platform: 'android' })))
      .toBe('fellowship_too_many_devices');
    expect((await events()).length).toBe(5);
  });

  test("replacing somebody else's key", async () => {
    const { deps, deviceId } = await enrolled();

    await reasonOf(replaceKey(deps, await googleCaller('sue@example.org'), { deviceId, publicKey: newPublicKey() }));

    expect(await events('replaceKey')).toEqual([]);
  });

  test('a takeover with a key that no longer matches', async () => {
    const { deps, deviceId } = await enrolled();

    await reasonOf(takeOverDevice(deps, await googleCaller(), { deviceId, publicKey: newPublicKey() }));

    expect(await events('takeOver')).toEqual([]);
  });

  test('revoking a device that does not exist', async () => {
    const { deps } = fake();

    expect(await reasonOf(adminRevoke(deps, { deviceId: 'd_nobody' }))).toBe('fellowship_no_such_device');
    expect(await events()).toEqual([]);
  });
});

describe('a takeover that proves the private key', () => {
  test('is recorded as proved', async () => {
    const { deps, deviceId, publicKey, privateKey } = await enrolled();
    const signIn = await googleCaller();

    await takeOverDevice(deps, signIn, {
      deviceId,
      publicKey,
      keySignature: signedBy(privateKey, takeoverStatement(deviceId, signIn)),
    });

    expect(await events('takeOver')).toEqual([expect.objectContaining({ keyProved: true })]);
  });

  test.each([
    ['another key', () => keyPair().privateKey, (deviceId: string, signIn: Caller) => takeoverStatement(deviceId, signIn)],
    ['another sign-in', undefined, (deviceId: string) => `takeover:${deviceId}:google_other:${Math.floor(Date.now() / 1000)}`],
    ['another device', undefined, (_deviceId: string, signIn: Caller) => takeoverStatement('d_other', signIn)],
  ])('signed with %s is refused, and leaves everything as it was', async (_what, otherKey, statement) => {
    const { deps, deviceId, publicKey, privateKey } = await enrolled();
    const anHourAgo = Math.floor(Date.now() / 1000) - 3600;
    const oldPhone = deviceCaller(deviceId, 7, { auth_time: anHourAgo });
    const signIn = await googleCaller();

    const keySignature = signedBy(otherKey?.() ?? privateKey, statement(deviceId, signIn));

    expect(await reasonOf(takeOverDevice(deps, signIn, { deviceId, publicKey, keySignature })))
      .toBe('fellowship_key_mismatch');
    expect(await events('takeOver')).toEqual([]);
    await expect(devices.requireLiveDevice(deps, oldPhone)).resolves.toBeDefined();

    // Link enrols as new after a refusal, with the same sign-in.
    await expect(enrol(deps, signIn, { publicKey: newPublicKey(), platform: 'android' })).resolves.toBeDefined();
  });

  test.each([
    ['empty', ''],
    ['not base64 of anything', 'not a signature'],
    ['not a string', 42],
    ['too long', 'A'.repeat(5000)],
  ])('a signature that is %s is refused', async (_what, keySignature) => {
    const { deps, deviceId, publicKey } = await enrolled();

    expect(await reasonOf(takeOverDevice(deps, await googleCaller(), { deviceId, publicKey, keySignature })))
      .toBe('fellowship_key_mismatch');
  });
});

describe('how long the record is kept', () => {
  const daysAgo = (days: number) => Timestamp.fromMillis(Date.now() - days * 86400000);

  test.each([
    ['no message window', undefined],
    ['messages kept for ever', { retentionDays: 0 }],
    ['a short message window', { retentionDays: 30 }],
  ])('a year, with %s', async (_name, config) => {
    const { deps } = fake();
    if (config !== undefined) {
      await db.collection('config').doc('messaging').set(config);
    }

    await db.collection('deviceEvents').doc('old').set({ memberId: 7, kind: 'enrol', at: daysAgo(400) });
    await db.collection('deviceEvents').doc('recent').set({ memberId: 7, kind: 'enrol', at: daysAgo(300) });
    await db.collection('deviceEvents').doc('new').set({ memberId: 7, kind: 'enrol', at: daysAgo(1) });

    await sweep(deps);

    expect((await db.collection('deviceEvents').get()).docs.map((doc) => doc.id).sort()).toEqual(['new', 'recent']);
  });
});

describe("telling the member's other phones", () => {
  /** A phone for `memberId`, enrolled with its own push token, and its id. */
  async function phone(deps: Deps, memberId: number, pushToken?: string): Promise<string> {
    const { deviceId } = await enrol(deps, await unityCaller(memberId), { publicKey: newPublicKey(), platform: 'android', pushToken });

    return deviceId;
  }

  /** The entry of this kind for this device, as the trigger is handed it. */
  async function entry(kind: string, deviceId: string): Promise<{ id: string; data: Data }> {
    const [found] = (await db.collection('deviceEvents').where('kind', '==', kind).where('deviceId', '==', deviceId).get()).docs;

    return { id: found.id, data: found.data() };
  }

  async function noticeFor(deps: Deps, kind: string, deviceId: string): Promise<void> {
    const { id, data } = await entry(kind, deviceId);

    await pushDeviceNotice(deps, id, data);
  }

  test("a new phone is told to the member's other live phones, and only to them", async () => {
    const { deps, pushes } = fake();
    await phone(deps, 7, 'first');
    await phone(deps, 7);
    const gone = await phone(deps, 7, 'gone');
    await adminRevoke(deps, { deviceId: gone });
    await phone(deps, 8, 'sues');
    const added = await phone(deps, 7, 'added');

    const { id } = await entry('enrol', added);
    pushes.length = 0;
    await noticeFor(deps, 'enrol', added);

    expect(pushes.map((push) => push.token)).toEqual(['first']);
    expect(pushes[0].data).toEqual({ v: '1', t: 'device', e: id, kind: 'enrol' });
    expect(Object.keys(pushes[0])).not.toContain('notification');
  });

  test('a replaced key and a takeover are told too, but not to the device they happened to', async () => {
    const { deps, pushes } = fake();
    await phone(deps, 7, 'first');
    const key = keyPair();
    const { deviceId } = await enrol(deps, await unityCaller(7), { publicKey: key.publicKey, platform: 'android', pushToken: 'second' });

    await replaceKey(deps, await unityCaller(7), { deviceId, publicKey: key.publicKey });
    pushes.length = 0;
    await noticeFor(deps, 'replaceKey', deviceId);
    expect(pushes.map((push) => [push.token, (push.data as Data).kind])).toEqual([['first', 'replaceKey']]);

    await takeOverDevice(deps, await googleCaller(), { deviceId, publicKey: key.publicKey, pushToken: 'third' });
    pushes.length = 0;
    await noticeFor(deps, 'takeOver', deviceId);
    expect(pushes.map((push) => [push.token, (push.data as Data).kind])).toEqual([['first', 'takeOver']]);
  });

  test('changes that only take access away are not told', async () => {
    const { deps, pushes } = fake();
    await phone(deps, 7, 'first');
    const second = await phone(deps, 7, 'second');
    const third = await phone(deps, 7, 'third');

    await signOut(deps, deviceCaller(second, 7));
    await adminRevoke(deps, { deviceId: third });
    pushes.length = 0;

    await noticeFor(deps, 'signOut', second);
    await noticeFor(deps, 'adminRevoke', third);

    expect(pushes).toEqual([]);
  });

  test('an entry that is not one of ours is ignored', async () => {
    const { deps, pushes } = fake();
    await phone(deps, 7, 'first');
    pushes.length = 0;

    await pushDeviceNotice(deps, 'x', { kind: 'enrol', memberId: '7', deviceId: 'd_x' });
    await pushDeviceNotice(deps, 'x', { memberId: 7, deviceId: 'd_x' });

    expect(pushes).toEqual([]);
  });

  test("a token FCM no longer knows is cleared, and a failure doesn't throw", async () => {
    const forgotten = fake({ pushError: 'messaging/registration-token-not-registered' });
    const first = await phone(forgotten.deps, 7, 'first');
    await noticeFor(forgotten.deps, 'enrol', await phone(forgotten.deps, 7, 'added'));
    expect((await db.collection('devices').doc(first).get()).get('pushToken')).toBeNull();

    const failing = fake({ pushError: 'messaging/internal-error' });
    const other = await phone(failing.deps, 8, 'other');
    await noticeFor(failing.deps, 'enrol', await phone(failing.deps, 8, 'added'));
    expect((await db.collection('devices').doc(other).get()).get('pushToken')).toBe('other');
  });
});
