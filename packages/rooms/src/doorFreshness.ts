/**
 * Freshness of the room behind a door.
 *
 * The certified chain shows that a head descends from the room's founding
 * record. It cannot show that the head is still the room's: an old prefix of
 * a chain stays validly signed after the room moved on, and a member that
 * was removed could show a newcomer the prefix in which it still belonged.
 *
 * So members attest their head. Each signs, with its certified group
 * identity, that this head, with this door epoch and whether that door is
 * current, is the room's head at a time `at`: when its head changes and
 * every minute while the room has a door to attest for, the typed
 * words-and-PIN door while it is current or the door of a live invitation
 * link. The signatures go to the coordinator over the room's own links, and
 * the coordinator hands them to a newcomer with the chain, or with the
 * proof of a successor.
 *
 * A newcomer counts a signature only from a member of the head it obtained
 * from the chain it verified itself, never from a list the attestation or
 * anyone else supplied. It needs at least half of that head's members,
 * rounded up, each signature at most three minutes old, allowing five
 * minutes of clock difference. Members never sign a head they left behind,
 * so a removed member cannot gather a current attestation for an old head.
 *
 * Half rounded up, not a majority: one offline member of two, or two of
 * five, never closes the door.
 */
import {
  isGroupIdentity,
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import type { RollingView } from "./rollingGroupRecords";
import { DoorNotCurrent } from "./connectionProblems";

/** How old a member's signature may be when a newcomer checks it. */
export const DOOR_FRESH_MS = 3 * 60_000;
/** The clock difference allowed between a member and a newcomer. */
export const DOOR_SKEW_MS = 5 * 60_000;
/** How often a member signs its head again while there is a door. */
export const DOOR_FRESH_EVERY_MS = 60_000;

/** One member's signature: its head is the room's at `at`. */
export type DoorFreshness = {
  member: string;
  at: number;
  signature: string;
};

/** A head's door admits newcomers: it is on, and nobody that knew its words
 * left for good since it opened. */
export const doorCurrent = (view: RollingView) =>
  view.door?.state === "on" && !view.doorStale;
/** A head has a door members attest for: the typed door while it is
 * current, or the door of its certified invitation link. */
export const doorAttested = (view: RollingView) =>
  doorCurrent(view) || view.invitation !== undefined;

/** What a member signs. Every field but `member` and `at` comes from the
 * signer's, and later the verifier's, own verified view of the chain. */
const freshBytes = (view: RollingView, member: string, at: number) =>
  rollingBytes("door-fresh", [
    view.anchor,
    view.head,
    view.epoch,
    view.door?.epoch ?? 0,
    doorCurrent(view),
    member,
    at,
  ]);

/** Signatures an attestation needs at a head: half its members, rounded up. */
export const doorQuorum = (view: RollingView) =>
  Math.max(1, Math.ceil(view.members.length / 2));

/** This member's signature over its current head. Refused for a head with
 * no door to attest for. */
export async function signDoorFreshness(
  view: RollingView,
  signer: RollingSigner,
  at = Date.now(),
): Promise<DoorFreshness> {
  if (!doorAttested(view)) throw new DoorNotCurrent();
  return {
    member: signer.identity,
    at,
    signature: await signer.sign(freshBytes(view, signer.identity, at)),
  };
}

const recent = (at: unknown, now: number): at is number =>
  typeof at === "number" &&
  Number.isSafeInteger(at) &&
  at <= now + DOOR_SKEW_MS &&
  at >= now - DOOR_FRESH_MS - DOOR_SKEW_MS;

/** One signature, if a member of `view` made it over `view` recently. */
async function readFreshness(
  view: RollingView,
  value: unknown,
  now: number,
): Promise<DoorFreshness | undefined> {
  const f = value as Partial<DoorFreshness> | undefined;
  if (
    !f ||
    !isGroupIdentity(f.member) ||
    !view.members.some((m) => m.identity === f.member) ||
    !recent(f.at, now) ||
    !isSignature(f.signature)
  )
    return undefined;
  try {
    await verifyRollingSignature(
      f.member,
      freshBytes(view, f.member, f.at),
      f.signature,
    );
  } catch {
    return undefined;
  }
  return { member: f.member, at: f.at, signature: f.signature };
}

/**
 * A newcomer's check that `view`, a head it verified itself, is the room's
 * current one: at least `doorQuorum` distinct members of `view` signed it
 * recently.
 */
export async function verifyHeadFreshness(
  view: RollingView,
  signatures: unknown,
  now = Date.now(),
): Promise<void> {
  if (!Array.isArray(signatures) || signatures.length > view.members.length)
    throw new DoorNotCurrent();
  const signers = new Set<string>();
  for (const signature of signatures) {
    const read = await readFreshness(view, signature, now);
    if (read) signers.add(read.member);
  }
  if (signers.size < doorQuorum(view)) throw new DoorNotCurrent();
}
/**
 * The check of an arrival through the typed door, over its first link:
 * the head's door must be current, and the head the room's current one.
 */
export async function verifyDoorFreshness(
  view: RollingView,
  signatures: unknown,
  now = Date.now(),
): Promise<void> {
  if (!doorCurrent(view)) throw new DoorNotCurrent();
  await verifyHeadFreshness(view, signatures, now);
}

/**
 * The coordinator's book of members' signatures for its current head: the
 * newest of each member, dropped when the head changes.
 */
export class DoorFreshnessBook {
  private head = "";
  private readonly signatures = new Map<string, DoorFreshness>();
  private waiters: (() => void)[] = [];

  /** Keep a member's signature over `view`, once it verifies. */
  async add(view: RollingView, value: unknown, now = Date.now()) {
    if (!doorAttested(view)) return false;
    const read = await readFreshness(view, value, now);
    if (!read) return false;
    if (this.head !== view.head) {
      this.head = view.head;
      this.signatures.clear();
    }
    const known = this.signatures.get(read.member);
    if (!known || known.at < read.at) this.signatures.set(read.member, read);
    for (const wake of this.waiters.splice(0)) wake();
    return true;
  }
  /** The recent signatures over `view`, newest first, if they make a
   * quorum. */
  attestation(
    view: RollingView,
    now = Date.now(),
  ): DoorFreshness[] | undefined {
    if (this.head !== view.head || !doorAttested(view)) return undefined;
    const signatures = [...this.signatures.values()]
      .filter((s) => recent(s.at, now))
      .sort((a, b) => b.at - a.at);
    return signatures.length < doorQuorum(view) ? undefined : signatures;
  }
  /** Wait until a quorum signed `view`. */
  async ready(
    view: RollingView,
    signal: AbortSignal,
  ): Promise<DoorFreshness[]> {
    for (;;) {
      const attestation = this.attestation(view);
      if (attestation) return attestation;
      signal.throwIfAborted();
      await new Promise<void>((resolve, reject) => {
        this.waiters.push(resolve);
        signal.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        });
      });
    }
  }
}
