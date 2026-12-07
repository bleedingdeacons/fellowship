import { HttpsError } from 'firebase-functions/v2/https';
import { beforeEach, expect, test, vi } from 'vitest';
import { loggingRefusals } from '../src/refusals';

const { warn } = vi.hoisted(() => ({ warn: vi.fn() }));

vi.mock('firebase-functions/logger', () => ({ warn }));

beforeEach(() => warn.mockReset());

const failing = (error: Error) => loggingRefusals(() => Promise.reject(error)).catch((thrown: unknown) => thrown);

test('what works is passed on, and nothing is logged', async () => {
  expect(await loggingRefusals(async () => 7)).toBe(7);
  expect(warn).not.toHaveBeenCalled();
});

test.each([
  ['with its reason', { reason: 'fellowship_bad_id_token' }, 'fellowship_bad_id_token'],
  ['with its code when it gives none', undefined, 'unauthenticated'],
])('a refusal is logged %s, and passed on', async (_name, details, reason) => {
  const refusal = new HttpsError('unauthenticated', 'That sign-in could not be verified.', details);

  expect(await failing(refusal)).toBe(refusal);
  expect(warn).toHaveBeenCalledExactlyOnceWith('A phone was refused', { reason });
});

test.each([
  ['being rate limited', new HttpsError('resource-exhausted', 'Too many.', { reason: 'fellowship_rate_limited' })],
  ['a failure, which Firebase logs itself', new Error('broken')],
])('%s is only passed on', async (_name, error) => {
  expect(await failing(error)).toBe(error);
  expect(warn).not.toHaveBeenCalled();
});
