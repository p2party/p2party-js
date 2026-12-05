/**
 * Freshness of a room behind a door.
 *
 * A chain proof shows a coordinator certified at some head, but an old
 * prefix of a room's chain stays validly signed after the room moved on. A
 * member that was removed and kept an old door's words and key could show an
 * arrival that prefix, where it still belonged and its door was current.
 *
 * So the coordinator's invitation also carries an attestation: members of
 * the room at the invitation's head each signed, with their certified group
 * identities, that this head and door epoch are current at a time `at`.
 * Members sign their current head when it changes and every minute while the
 * door is on, and send the signature to the coordinator over the room's own
 * links. An arrival accepts the attestation only from at least half of the
 * head's members (rounded up) and only when every signature is at most three
 * minutes old, allowing five minutes of clock difference. Members never sign
 * a head they have left behind, so a removed member cannot gather them.
 *
 * Half rounded up, not a majority: one offline member of two, or two of
 * five, never closes the door. A party that alone formed that quorum at a
 * past head, and kept that door's words and key, can still pass for that
 * past room to someone who holds only those words (docs/one-room.md).
 */
import {
  isGroupIdentity,
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import type { RollingView } from "./rollingGroupRecords";

/** How old a member's signature may be when an arrival checks it. */
export const DOOR_FRESH_MS = 3 * 60_000;
/** The clock difference allowed between a member and an arrival. */
export const DOOR_SKEW_MS = 5 * 60_000;
/** How often a member signs its head again while the door is on. */
export const DOOR_FRESH_EVERY_MS = 60_000;

/** One member's signature: this head and door epoch are current at `at`. */
export type DoorFreshness = {
  member: string;
  at: number;
  signature: string;
};
/** What an arrival checks: signatures of members at one head. */
export type DoorAttestation = {
  head: string;
  epoch: number;
  door: number;
  signatures: DoorFreshness[];
};

const freshBytes = (view: RollingView, member: string, at: number) =>
  rollingBytes("door-fresh", [
    view.anchor,
    view.head,
    view.epoch,
    view.door?.epoch ?? 0,
    member,
    at,
  ]);

/** Signatures an attestation needs at a head: half its members, rounded up. */
export const doorQuorum = (view: RollingView) =>
  Math.max(1, Math.ceil(view.members.length / 2));

/** This member's signature over its current head. */
export async function signDoorFreshness(
  view: RollingView,
  signer: RollingSigner,
  at = Date.now(),
): Promise<DoorFreshness> {
  return {
    member: signer.identity,
    at,
    signature: await signer.sign(freshBytes(view, signer.identity, at)),
  };
}

const fresh = (at: unknown, now: number): at is number =>
  typeof at === "number" &&
  Number.isSafeInteger(at) &&
  at <= now + DOOR_SKEW_MS &&
  at >= now - DOOR_FRESH_MS - DOOR_SKEW_MS;

/** A member's signature, checked against the head it names. */
export async function readDoorFreshness(
  view: RollingView,
  value: unknown,
  now = Date.now(),
): Promise<DoorFreshness | undefined> {
  const f = value as Partial<DoorFreshness> | undefined;
  if (
    !f ||
    typeof f.member !== "string" ||
    !isGroupIdentity(f.member) ||
    !view.members.some((m) => m.identity === f.member) ||
    !fresh(f.at, now) ||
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
 * The arrival's check: an attestation of the proof's head and door epoch by
 * at least `doorQuorum` distinct members of that head, each recent.
 */
export async function verifyDoorAttestation(
  view: RollingView,
  value: unknown,
  now = Date.now(),
): Promise<void> {
  const a = value as Partial<DoorAttestation> | undefined;
  if (
    !a ||
    a.head !== view.head ||
    a.epoch !== view.epoch ||
    a.door !== view.door?.epoch ||
    !Array.isArray(a.signatures) ||
    a.signatures.length > view.members.length
  )
    throw Error("The room did not show that its door is current.");
  const signers = new Set<string>();
  for (const signature of a.signatures) {
    const read = await readDoorFreshness(view, signature, now);
    if (read) signers.add(read.member);
  }
  if (signers.size < doorQuorum(view))
    throw Error("Too few of the room's members confirmed it recently.");
}

/**
 * The coordinator's book of members' signatures for its current head: the
 * newest of each member, dropped when the head changes.
 */
export class DoorFreshnessBook {
  private head = "";
  private readonly signatures = new Map<string, DoorFreshness>();
  private waiters: (() => void)[] = [];

  /** Keep a member's signature for `view`, once it verifies. */
  async add(view: RollingView, value: unknown, now = Date.now()) {
    const read = await readDoorFreshness(view, value, now);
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
  /** An attestation of `view`, if enough members signed it recently. */
  attestation(
    view: RollingView,
    now = Date.now(),
  ): DoorAttestation | undefined {
    if (this.head !== view.head) return undefined;
    const signatures = [...this.signatures.values()].filter((s) =>
      fresh(s.at, now),
    );
    if (signatures.length < doorQuorum(view)) return undefined;
    return {
      head: view.head,
      epoch: view.epoch,
      door: view.door?.epoch ?? 0,
      signatures,
    };
  }
  /** Wait until an attestation of `view` is at hand. */
  async ready(
    view: RollingView,
    signal: AbortSignal,
  ): Promise<DoorAttestation> {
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
