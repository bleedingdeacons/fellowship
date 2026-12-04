import { Deps } from './deps';
import { pushTo } from './background';

/**
 * Who has joined Link, in `fellows/{memberId}`, so the others can welcome them.
 *
 * <b>Joining is a member's first phone</b>, enrolled in the same transaction that
 * writes the entry, so two sign-ins at once can't both be first. A second phone,
 * a takeover or a new key isn't joining. A member whose phones were enrolled before
 * this record began is entered with `welcome: false` at their next enrolment, so
 * they aren't greeted as new.
 *
 * Every live device may read the record. It holds a member id and a time, and the
 * directory already hands every member those ids; the name stays in WordPress, and
 * each phone looks it up in its own directory. Erasure deletes the member's entry.
 */

/**
 * Tells every live phone but the new member's own that somebody joined.
 *
 * <b>It says who and nothing else</b>: the member id, opaque like a message's `s`.
 * The phone names them from its directory, and shows a card the member can tap
 * twice to write a welcome, or swipe away.
 *
 * A failed push is logged and left. Link also reads the record at each sync, so a
 * phone the push didn't reach still shows the card. A trigger can run twice; Link
 * keys the notification on the member, so a repeat replaces itself.
 */
export async function pushJoinNotice(
  deps: Deps,
  fellow: { memberId?: unknown; welcome?: unknown },
): Promise<void> {
  if (fellow.welcome !== true || !Number.isInteger(fellow.memberId)) {
    return;
  }

  const live = await deps.db.collection('devices').where('status', '==', 'live').get();

  const notice = { v: '1', t: 'joined', m: String(fellow.memberId) };

  await Promise.all(
    live.docs
      .filter((device) => device.get('memberId') !== fellow.memberId)
      .map((device) => {
        const token = device.get('pushToken');

        return typeof token === 'string' && token !== ''
          ? pushTo(deps, device.ref, token, notice, 'A join notice failed; the phone will see it at its next sync')
          : undefined;
      }),
  );
}

/** Forgets that a member joined, for erasure. */
export async function forgetFellow(deps: Deps, memberId: number): Promise<void> {
  await deps.db.collection('fellows').doc(String(memberId)).delete();
}
