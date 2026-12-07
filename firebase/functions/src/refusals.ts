import { HttpsError } from 'firebase-functions/v2/https';
import * as logger from 'firebase-functions/logger';

/**
 * Runs what a phone asked for, logging why when it is refused. Otherwise only the
 * status is in the log, and a 401 could be any of several things.
 *
 * Being rate limited is left out: a line each would let a flood fill the log too. A
 * failure that isn't a refusal is logged by Firebase itself.
 */
export async function loggingRefusals<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (error instanceof HttpsError && error.code !== 'resource-exhausted') {
      const reason = (error.details as { reason?: string } | undefined)?.reason;

      logger.warn('A phone was refused', { reason: reason ?? error.code });
    }

    throw error;
  }
}
