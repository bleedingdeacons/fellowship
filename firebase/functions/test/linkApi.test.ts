import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { HttpsError } from 'firebase-functions/v2/https';
import { beforeEach, describe, expect, test, vi } from 'vitest';
import { adminRevoke } from '../src/admin';
import { verifiedAttestations } from '../src/attestation';
import { countReceipt, pushDeviceNotice, pushInboxEntry } from '../src/background';
import {
  ENVELOPE_MAX_LENGTH,
  KEM_PUBLIC_KEY_BYTES,
  MAX_DEVICES_PER_MEMBER,
  PUSH_ENVELOPE_MAX_LENGTH,
  REGION,
  SEND_MAX,
  SIGNATURE_BYTES,
  SIGNING_PUBLIC_KEY_BYTES,
} from '../src/config';
import type { Caller, Deps } from '../src/deps';
import * as devices from '../src/devices';
import { pushJoinNotice } from '../src/fellows';
import * as messaging from '../src/messaging';
import {
  auth,
  certificates,
  db,
  deviceCaller,
  fake,
  type Fake,
  googleCaller,
  newPhone,
  type Phone,
  PROJECT,
  resetEmulators,
  sign,
  unityCaller,
} from './support';

/*
 * What Link asks the Functions and Firestore, and what each answers, from the
 * file both repositories keep: firebase/fixtures/link-api.json.
 *
 * The Functions, the site and the phones are each updated on their own, so a
 * field renamed in one place is a phone that cannot sign in or send. The calls
 * are given statements holding just what the site's own test
 * (tests/LinkApiContractTest.php) checks it signs. The Firestore requests go to
 * the emulator over HTTP as a signed-in phone, so the access rules are held to
 * the file too.
 */

// index.ts starts Firebase itself, and support.ts already has.
vi.mock('firebase-admin/app', async (original) => {
  const app = await original<typeof import('firebase-admin/app')>();

  return { ...app, initializeApp: (...options: Parameters<typeof app.initializeApp>) => app.getApps()[0] ?? app.initializeApp(...options) };
});

type Json = Record<string, unknown>;

interface Call {
  function: string;
  bearer: '{sign_in}' | '{device_token}';
  data: Json;
  status: number;
  answer: Json;
}

interface Exchange {
  method: string;
  path: string;
  body?: Json;
  status: number;
  answer?: unknown;
}

const file = JSON.parse(readFileSync(resolve(__dirname, '../../fixtures/link-api.json'), 'utf8')) as {
  limits: Record<string, number>;
  statements: Record<string, Json>;
  password_sign_in: { uid: string; claims: Json };
  functions: { region: string; calls: Record<string, Call> };
  firestore: Record<string, Exchange>;
  pushes: Record<string, Json>;
};

/** When everything in the file happens, in seconds. */
const NOW = 1_835_000_000;
const MESSAGE = NOW * 1000 * 1024;
const STORED_AT = '2028-02-24T10:13:20.5Z';

let world: Fake;
let deps: Deps;

/** What the names in braces stand for in this test. */
let named: Record<string, string>;

/** The value with each name in braces filled in. */
function filled<T>(value: T): T {
  const text = JSON.stringify(value).replace(/\{([a-z_]+)\}/g, (whole, name: string) => named[name] ?? whole);

  return JSON.parse(text) as T;
}

function statement(about: string): string {
  return sign({ ...filled(file.statements[about]), iat: NOW, exp: NOW + 300 });
}

async function signIn(email: string): Promise<Caller> {
  return googleCaller(email, { auth_time: NOW });
}

async function enrolled(memberId: number, email: string, phone: Phone, pushToken: string, label?: string): Promise<{ deviceId: string; token: string }> {
  const caller = await signIn(email);
  const attestation = sign({ kind: 'member', sub: caller.uid, memberId, iat: NOW, exp: NOW + 300 });

  return devices.enrol(deps, caller, { ...phone.keys, platform: 'android', pushToken, label, attestation });
}

beforeEach(async () => {
  await resetEmulators();
  world = fake();
  deps = {
    ...world.deps,
    attestations: verifiedAttestations(certificates, () => NOW * 1000),
    now: () => NOW * 1000,
  };
  named = {
    project: PROJECT,
    c: randomBytes(1144).toString('base64'),
    p: randomBytes(400).toString('base64'),
  };
});

/** Dave's phone, the one asking, and then Sue's. */
async function bothPhones(): Promise<{ dave: Phone; custom: string }> {
  const dave = newPhone();
  const sue = newPhone();
  const mine = await enrolled(7, 'dave@example.org', dave, 'push-dave');
  const theirs = await enrolled(8, 'sue@example.org', sue, 'push-sue');
  named.device = mine.deviceId;
  named.their_device = theirs.deviceId;
  named.their_kem_public_key = sue.keys.kemPublicKey;

  return { dave, custom: mine.token };
}

/** Send from one member to another, as sendMessage does. */
async function sent(from: number, to: number): Promise<void> {
  const reach = await messaging.reachOf(deps, [to]);
  await messaging.deliver(
    deps,
    { memberIds: [to], kind: 'members' },
    from,
    MESSAGE,
    reach.devices.map(({ deviceId }) => ({ deviceId, v: 1, c: named.c, p: named.p })),
  );
}

describe('the Functions answer Link as the shared file says', () => {
  const functions: Record<string, (deps: Deps, caller: Caller | undefined, data: Json) => Promise<unknown>> = {
    enrol: devices.enrol,
    takeOverDevice: devices.takeOverDevice,
    replaceKey: devices.replaceKey,
    signOut: devices.signOut,
    resolveAudience: messaging.resolveAudience,
    sendMessage: messaging.sendMessage,
  };

  test.each(Object.keys(file.functions.calls))('%s', async (name) => {
    const call = file.functions.calls[name];
    const signingIn = call.bearer === '{sign_in}';
    const takingOver = call.function === 'takeOverDevice';

    // Before the call: whose phones there are.
    const phone = newPhone();
    const { dave } = signingIn && call.function === 'enrol' ? { dave: phone } : await bothPhones();
    if (name === 'enrol one phone too many') {
      for (let i = 0; i < MAX_DEVICES_PER_MEMBER; i++) {
        await enrolled(7, 'dave@example.org', newPhone(), 'push');
      }
    }
    if (name.includes('that was removed')) {
      await adminRevoke(deps, { deviceId: named.device });
    }
    if (name === 'take over a phone nobody knows') {
      named.device = 'd_unknown';
    }
    if (name === 'send when who it reaches has changed') {
      await enrolled(8, 'sue@example.org', newPhone(), 'push-sue-2');
    }

    // Who is asking, and with what.
    const caller = signingIn ? await signIn('dave@example.org') : deviceCaller(named.device, 7);
    if (signingIn) {
      named.sign_in_user = caller.uid;
      named.statement = statement('confirm a member');
      named.kem_public_key = phone.keys.kemPublicKey;
      named.signing_public_key = phone.keys.signingPublicKey;
    } else {
      named.statement = statement('confirm who a message is for');
    }
    if (takingOver) {
      const key = name === 'take over with an older key' ? newPhone() : dave;
      named.signature = key.sign(`takeover:${named.device}:${caller.uid}:${NOW}`);
    }
    const data = filled(call.data);
    if (name === 'enrol with a sign-in already used') {
      await functions[call.function](deps, caller, data);
      await auth.createUser({ uid: caller.uid });
    }
    if (name === 'send too often') {
      for (let i = 0; i < SEND_MAX; i++) {
        await functions[call.function](deps, caller, { ...data, id: MESSAGE + i + 1 });
      }
    }

    // As firebase-functions puts an answer or a refusal on the wire.
    let status = 200;
    let answer: Json;
    try {
      answer = { result: await functions[call.function](deps, caller, data) };
    } catch (error) {
      if (!(error instanceof HttpsError)) {
        throw error;
      }
      status = error.httpErrorCode.status;
      answer = { error: error.toJSON() };
    }
    answer = JSON.parse(JSON.stringify(answer)) as Json;

    // What was made afresh is checked for itself, then given its value in the file.
    const result = answer.result as Json | undefined;
    if (typeof result?.token === 'string') {
      expect(await firebaseSignIn(result.token)).toMatchObject({ sub: result.deviceId, memberId: 7, kind: 'device' });
      named.custom_token = result.token;
      named.device ??= String(result.deviceId);
    }
    if (call.function === 'resolveAudience' && result !== undefined) {
      expect(Math.floor(Number(result.id) / 1024)).toBe(NOW * 1000);
      result.id = MESSAGE;
    }

    expect(answer).toEqual(filled(call.answer));
    expect(status).toBe(call.status);
  });

  test('a password sign-in, as the site makes one, enrols a phone', async () => {
    const { uid, claims } = file.password_sign_in;
    const caller = await unityCaller(7);
    Object.assign(caller, { uid, token: { ...caller.token, uid, sub: uid, auth_time: NOW, ...claims } });
    named.sign_in_user = uid;

    const answer = await devices.enrol(deps, caller, {
      ...newPhone().keys,
      platform: 'android',
      attestation: statement('confirm a member'),
    });

    expect(answer.memberId).toBe(7);
  });

  test('a committee and the GSRs, as the site signs them, reach who they name', async () => {
    await bothPhones();

    const answer = await messaging.resolveAudience(deps, deviceCaller(named.device, 7), {
      committees: ['literature'],
      gsrs: true,
      attestation: statement('confirm a committee and the GSRs'),
    });

    expect(answer.devices.map((device) => device.memberId)).toEqual([8]);
  });

  test('each is deployed under the name and in the region Link calls', async () => {
    const deployed = (await import('../src/index')) as unknown as Record<string, { __endpoint?: { region?: string[]; callableTrigger?: unknown } }>;

    expect(file.functions.region).toBe(REGION);
    for (const { function: name } of Object.values(file.functions.calls)) {
      expect(deployed[name]?.__endpoint?.callableTrigger, name).toBeDefined();
      expect(deployed[name].__endpoint?.region, name).toEqual([REGION]);
    }
  });
});

test('the sizes are the ones Link keeps to', () => {
  expect(file.limits).toEqual({
    kem_public_key_bytes: KEM_PUBLIC_KEY_BYTES,
    signing_public_key_bytes: SIGNING_PUBLIC_KEY_BYTES,
    signature_bytes: SIGNATURE_BYTES,
    envelope_characters: ENVELOPE_MAX_LENGTH,
  });
});

describe('Firestore answers Link as the shared file says', () => {
  /** What must be there before the request, by its name in the file. */
  const arrange: Record<string, () => Promise<void>> = {
    'collect messages': () => sent(8, 7),
    'collect one message': () => sent(8, 7),
    'say a message arrived': () => sent(8, 7),
    'say a message was read': () => sent(8, 7),
    'how far a sent message got': async () => {
      await sent(7, 8);
      await countReceipt(deps, String(MESSAGE), '8', undefined, { receivedAt: STORED_AT });
    },
    'changes to my phones': async () => {
      const tablet = newPhone();
      const { deviceId } = await enrolled(7, 'dave@example.org', tablet, 'push-tablet', 'Dave\'s tablet');
      const caller = await signIn('dave@example.org');
      await devices.takeOverDevice(deps, caller, {
        platform: 'ios',
        deviceId,
        keySignature: tablet.sign(`takeover:${deviceId}:${caller.uid}:${NOW}`),
        attestation: sign({ kind: 'member', sub: caller.uid, memberId: 7, iat: NOW, exp: NOW + 300 }),
      });
      named.other_device = deviceId;
    },
  };

  test.each(Object.keys(file.firestore))('%s', async (name) => {
    const { custom } = await bothPhones();
    await arrange[name]?.();
    const exchange = filled(file.firestore[name]);

    const { status, answer } = await firestore(exchange, await idToken(custom));

    expect(status, JSON.stringify(answer)).toBe(exchange.status);
    if (exchange.answer !== undefined) {
      expect(steady(answer)).toEqual(exchange.answer);
    }
  });
});

describe('a push holds what the shared file says', () => {
  const pushed = (token: string) => world.pushes.filter((push) => push.token === token);

  function holds(name: string, token: string): void {
    const [push, ...others] = pushed(token);
    const data = filled(file.pushes[name]);

    expect(others).toEqual([]);
    expect(push.data).toEqual(data);
    // On an iPhone the same fields sit beside `aps`.
    expect((push.apns as { payload: Json }).payload).toEqual({ aps: { contentAvailable: true }, ...data });
  }

  test('a message', async () => {
    await bothPhones();
    await pushInboxEntry(deps, named.their_device, String(MESSAGE), { c: named.c, p: named.p, senderMemberId: 7 });

    holds('a message', 'push-sue');
  });

  test('a message too long to carry', async () => {
    await bothPhones();
    await pushInboxEntry(deps, named.their_device, String(MESSAGE), {
      c: named.c,
      p: 'x'.repeat(PUSH_ENVELOPE_MAX_LENGTH),
      senderMemberId: 7,
    });

    holds('a message too long to carry', 'push-sue');
  });

  test('a phone was added', async () => {
    await bothPhones();
    const { deviceId } = await enrolled(7, 'dave@example.org', newPhone(), 'push-tablet');
    const event = (await db.collection('deviceEvents').where('deviceId', '==', deviceId).get()).docs[0];
    named.event = event.id;
    await pushDeviceNotice(deps, event.id, event.data());

    holds('a phone was added', 'push-dave');
  });

  test('somebody joined', async () => {
    await bothPhones();
    await pushJoinNotice(deps, (await db.collection('fellows').doc('8').get()).data() ?? {});

    holds('somebody joined', 'push-dave');
  });

  test('every push in the file is checked', () => {
    expect(Object.keys(file.pushes)).toEqual([
      'a message',
      'a message too long to carry',
      'a phone was added',
      'somebody joined',
    ]);
  });
});

/** Exchange a custom token for an ID token, as a phone does. */
async function idToken(customToken: string): Promise<string> {
  const response = await fetch(
    `http://${process.env.FIREBASE_AUTH_EMULATOR_HOST}/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=any`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: customToken, returnSecureToken: true }),
    },
  );
  const answer = (await response.json()) as Json;
  expect(answer).toMatchObject({ idToken: expect.any(String), refreshToken: expect.any(String), expiresIn: expect.any(String) });

  return String(answer.idToken);
}

/** The claims of the sign-in a custom token makes. */
async function firebaseSignIn(customToken: string): Promise<Json> {
  return JSON.parse(Buffer.from((await idToken(customToken)).split('.')[1], 'base64url').toString('utf8')) as Json;
}

async function firestore(exchange: Exchange, token: string): Promise<{ status: number; answer: unknown }> {
  const documents = `http://${process.env.FIRESTORE_EMULATOR_HOST}/v1/projects/${PROJECT}/databases/(default)/documents`;
  const response = await fetch(documents + (exchange.path.startsWith(':') ? '' : '/') + exchange.path, {
    method: exchange.method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: exchange.body === undefined ? undefined : JSON.stringify(exchange.body),
  });

  return { status: response.status, answer: await response.json() };
}

/**
 * Leave out when Firestore did things and the emulator's own mark for the last row,
 * and put the file's values where Firestore made up its own.
 */
function steady(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(steady);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }

  return Object.fromEntries(
    Object.entries(value)
      .filter(([key]) => !['readTime', 'createTime', 'updateTime', 'done'].includes(key))
      .map(([key, held]) => {
        if (key === 'timestampValue') {
          expect(held).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/);

          return [key, STORED_AT];
        }

        return [key, key === 'name' && typeof held === 'string' ? held.replace(/(deviceEvents\/)[^/]+$/, '$1{event}') : steady(held)];
      }),
  );
}
