import { isRollingDigest } from "./rollingGroupProtocol";
import { isGroupIdentity, type RollingSigner } from "./rollingGroupKeys";
import type {
  RollingMember,
  RollingView,
  RollingVote,
} from "./rollingGroupRecords";

type Head = {
  epoch: number;
  head: string;
  previous?: Head;
  view: WeakRef<RollingView>;
};
type History = {
  retired: ReadonlySet<string>;
  retiredPins: ReadonlySet<string>;
  active: ReadonlyMap<string, RollingMember>;
  pins: ReadonlySet<string>;
  lineage: Head;
};
const histories = new WeakMap<RollingView, History>();
type LockedVote = {
  epoch: number;
  parent: string;
  proposal: string;
  at: number;
  result?: Promise<RollingVote>;
};
type LocalJournal = {
  anchor: string;
  seen?: { epoch: number; head: string };
  lock?: LockedVote;
};
export type VoteCheckpoint = Omit<LockedVote, "result">;
export function voteCheckpoint(
  signer: RollingSigner,
  view: RollingView,
): VoteCheckpoint | undefined {
  const lock = currentJournal(signer, view).lock;
  if (!lock || lock.epoch <= view.epoch) return;
  return {
    epoch: lock.epoch,
    parent: lock.parent,
    proposal: lock.proposal,
    at: lock.at,
  };
}
export function restoreVoteCheckpoint(
  signer: RollingSigner,
  view: RollingView,
  lock?: VoteCheckpoint,
) {
  const journal = currentJournal(signer, view);
  if (!lock) return;
  if (
    lock.epoch !== view.epoch + 1 ||
    lock.parent !== view.head ||
    !isRollingDigest(lock.proposal) ||
    !Number.isSafeInteger(lock.at)
  )
    throw Error("Invalid saved membership vote.");
  if (journal.lock && journal.lock.proposal !== lock.proposal)
    throw Error("Conflicting saved membership vote.");
  journal.lock = { ...lock };
}
// Only locally used room identities enter this map. Keep one public vote
// reservation per identity for the tab's lifetime, even across signer wrappers.
const localJournals = new Map<string, LocalJournal>();
export function history(view: RollingView) {
  const h = histories.get(view);
  if (!h) throw Error("Verify the membership chain before using this view.");
  return h;
}
/** Only a locally verified chain can supply this position. The weak reference
 * avoids keeping a complete copy of every historical roster in memory. */
export function rollingAncestor(
  current: RollingView,
  epoch: number,
  head: string,
) {
  let link: Head | undefined = history(current).lineage;
  while (link && link.epoch > epoch) link = link.previous;
  if (link?.epoch === epoch && link.head === head) return link;
  return undefined;
}
export function assertRollingView(view: RollingView): void {
  history(view);
}
export type RollingEpochContext = Readonly<{
  roomId: string;
  anchor: string;
  epoch: number;
  head: string;
}>;
export const rollingEpochKeys = ["roomId", "anchor", "epoch", "head"];
export function rollingContext(view: RollingView): RollingEpochContext {
  history(view);
  return {
    roomId: view.roomId,
    anchor: view.anchor,
    epoch: view.epoch,
    head: view.head,
  };
}
export function checkRollingContext(
  view: RollingView,
  raw: Record<string, unknown>,
) {
  const c = rollingContext(view);
  if (
    raw.roomId !== c.roomId ||
    raw.anchor !== c.anchor ||
    raw.epoch !== c.epoch ||
    raw.head !== c.head
  )
    throw Error("The group record belongs to another room or epoch.");
  return c;
}
export function rollingContextFields(c: RollingEpochContext) {
  return [c.roomId, c.anchor, c.epoch, c.head];
}
export function requireRollingMember(view: RollingView, id: unknown): string {
  if (!isGroupIdentity(id) || !history(view).active.has(id))
    throw Error("The record names an uncertified member.");
  return id;
}
export function verified(
  view: RollingView,
  h: Pick<History, "retired" | "retiredPins">,
  previous?: Head,
) {
  Object.freeze(view.members);
  if (view.arriving) Object.freeze(view.arriving);
  if (view.paused) Object.freeze(view.paused);
  Object.freeze(view);
  const active = new Map<string, RollingMember>();
  const pins = new Set<string>();
  for (const member of view.members) {
    active.set(member.identity, member);
    pins.add(member.fingerprint);
  }
  histories.set(view, {
    ...h,
    active,
    pins,
    lineage: {
      epoch: view.epoch,
      head: view.head,
      previous,
      view: new WeakRef(view),
    },
  });
  return view;
}
export function bind(signer: RollingSigner, anchor: string) {
  const old = localJournals.get(signer.identity);
  if (old && old.anchor !== anchor)
    throw Error("Generate a fresh signing identity for each room.");
  if (old) return old;
  const journal: LocalJournal = { anchor };
  localJournals.set(signer.identity, journal);
  return journal;
}
export function currentJournal(signer: RollingSigner, view: RollingView) {
  history(view);
  const journal = bind(signer, view.anchor);
  const seen = journal.seen;
  if (seen) {
    if (view.epoch < seen.epoch)
      throw Error("This key has already observed a later certified epoch.");
    let ancestor = history(view).lineage;
    while (ancestor.epoch > seen.epoch) ancestor = ancestor.previous!;
    if (ancestor.head !== seen.head)
      throw Error("The new membership view conflicts with a certified epoch.");
    if (view.epoch === seen.epoch) return journal;
  }
  journal.seen = Object.freeze({ epoch: view.epoch, head: view.head });
  return journal;
}
/** Equivalent verified transcripts with different vote subsets share the same
 * local epoch cursor. Advancing the signer drops the old cursor. */
export function localEpochCursor(identity: string, view: RollingView) {
  const journal = localJournals.get(identity);
  const cursor = journal?.seen;
  return journal?.anchor === view.anchor &&
    cursor?.head === view.head &&
    cursor.epoch === view.epoch
    ? cursor
    : undefined;
}
/** Install the verified head before processing further control messages. This
 * also fences an old coordinator if it never voted for its own retirement. */
export function observeRollingView(
  signer: RollingSigner,
  view: RollingView,
): void {
  currentJournal(signer, view);
}
