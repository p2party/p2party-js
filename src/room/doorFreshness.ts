/**
 * The room behind a door, as an arrival checks it: a head statement.
 *
 * An arrival that knows only a door's words cannot check a room's anchor,
 * so a certified chain would prove no more to it than this, and it would
 * not fit a knock once members sign with post-quantum keys. The coordinator's
 * invitation carries instead one statement of its head:
 *
 *   room id, anchor, head, epoch, the door record, the head's members (their
 *   identities) and its coordinator (identity, connection certificate, name)
 *
 * signed by members of that head with their certified group identities, each
 * at a time `at`. Members sign their current head when it changes and every
 * minute while the door is on, and send the signature to the coordinator over
 * the room's own links. An arrival accepts the statement from at least half
 * of its listed members (rounded up), every counted signature at most three
 * minutes old, allowing five minutes of clock difference; the door record's
 * commitment must be its own locator's and the coordinator must be a listed
 * member. Members never sign a head they left behind, so a member removed
 * since cannot gather a current statement for an old head.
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
import {
  doorFields,
  doorRecord,
  memberFields,
  rollingMember,
  validRollingRoomId,
  type DoorRecord,
  type RollingMember,
  type RollingView,
} from "./rollingGroupRecords";
import { isRollingDigest } from "./rollingGroupProtocol";

/** How old a member's signature may be when an arrival checks it. */
export const DOOR_FRESH_MS = 3 * 60_000;
/** The clock difference allowed between a member and an arrival. */
export const DOOR_SKEW_MS = 5 * 60_000;
/** How often a member signs its head again while the door is on. */
export const DOOR_FRESH_EVERY_MS = 60_000;
/** The most members a statement lists. */
const MAX_MEMBERS = 256;

/** One member's signature over its head's statement, at `at`. */
export type DoorFreshness = {
  member: string;
  at: number;
  signature: string;
};
/** What an arrival checks: one head, signed by members of it. */
export type DoorHeadStatement = {
  roomId: string;
  anchor: string;
  head: string;
  epoch: number;
  door: DoorRecord;
  members: string[];
  coordinator: RollingMember;
  /** The door is current at this head: no member left for good since it
   * opened. Members sign only such heads. */
  doorCurrent: true;
  signatures: DoorFreshness[];
};
type Head = Omit<DoorHeadStatement, "signatures">;

/** The statement of a member's view, unsigned. */
export function headOf(view: RollingView): Head {
  const coordinator = view.members.find((m) => m.identity === view.host);
  if (view.door?.state !== "on" || view.doorStale || !coordinator)
    throw Error("This head has no current door.");
  return {
    roomId: view.roomId,
    anchor: view.anchor,
    head: view.head,
    epoch: view.epoch,
    door: view.door,
    members: view.members.map((m) => m.identity),
    coordinator,
    doorCurrent: true,
  };
}
const headBytes = (h: Head, member: string, at: number) =>
  rollingBytes("door-head", [
    h.roomId,
    h.anchor,
    h.head,
    h.epoch,
    doorFields(h.door),
    h.members,
    memberFields(h.coordinator),
    h.doorCurrent,
    member,
    at,
  ]);

/** Signatures a statement needs: half its members, rounded up. */
export const doorQuorum = (members: number) =>
  Math.max(1, Math.ceil(members / 2));

/** This member's signature over its current head. */
export async function signDoorFreshness(
  view: RollingView,
  signer: RollingSigner,
  at = Date.now(),
): Promise<DoorFreshness> {
  return {
    member: signer.identity,
    at,
    signature: await signer.sign(headBytes(headOf(view), signer.identity, at)),
  };
}

const fresh = (at: unknown, now: number): at is number =>
  typeof at === "number" &&
  Number.isSafeInteger(at) &&
  at <= now + DOOR_SKEW_MS &&
  at >= now - DOOR_FRESH_MS - DOOR_SKEW_MS;

/** A member's signature over `head`, if it verifies and is recent. */
async function readSignature(
  head: Head,
  value: unknown,
  now: number,
): Promise<DoorFreshness | undefined> {
  const f = value as Partial<DoorFreshness> | undefined;
  if (
    !f ||
    !isGroupIdentity(f.member) ||
    !head.members.includes(f.member) ||
    !fresh(f.at, now) ||
    !isSignature(f.signature)
  )
    return undefined;
  try {
    await verifyRollingSignature(
      f.member,
      headBytes(head, f.member, f.at),
      f.signature,
    );
  } catch {
    return undefined;
  }
  return { member: f.member, at: f.at, signature: f.signature };
}

/** Read an untrusted statement's fields, strictly. */
function readHead(value: unknown): Head {
  const s = value as Partial<DoorHeadStatement> | undefined;
  if (
    !s ||
    !validRollingRoomId(s.roomId) ||
    !isRollingDigest(s.anchor) ||
    !isRollingDigest(s.head) ||
    !Number.isSafeInteger(s.epoch) ||
    !Array.isArray(s.members) ||
    !s.members.length ||
    s.members.length > MAX_MEMBERS ||
    !s.members.every(isGroupIdentity) ||
    new Set(s.members).size !== s.members.length ||
    s.doorCurrent !== true
  )
    throw Error("The room's statement is malformed.");
  const coordinator = rollingMember(s.coordinator);
  if (!s.members.includes(coordinator.identity))
    throw Error("The statement's coordinator is not one of its members.");
  return {
    roomId: s.roomId!,
    anchor: s.anchor!,
    head: s.head!,
    epoch: s.epoch!,
    door: doorRecord(s.door),
    members: s.members,
    coordinator,
    doorCurrent: true,
  };
}

/** What an arrival holds independently of the door: its own locator's
 * commitment always, and the room's anchor when a link named it. */
export type DoorKnowledge = { locatorCommitment: string; anchor?: string };
/**
 * The room a door claims, as an arrival accepts it: what a recent quorum of
 * the head's declared members signed, at a door whose record commits to the
 * arrival's own locator (and, by link, under the anchor the link named).
 *
 * What this proves: the declared members agree on this head and signed it
 * in the last minutes. It does not authenticate the room to someone who
 * knows none of its members: that comes from the secret the arrival holds,
 * the words and PIN or the link's secret, through the completed session in
 * which the door's holder delivered this statement (doorAdmission.ts).
 */
export type ClaimedHead = DoorHeadStatement;

/**
 * Accept a door's statement as a claimed head: well-formed, its door record
 * committing to the arrival's locator, its anchor the expected one when the
 * arrival knows it, and signed recently by at least `doorQuorum` of the
 * members it lists. There is no check without the arrival's knowledge.
 */
export async function readClaimedHead(
  value: unknown,
  knowledge: DoorKnowledge,
  now = Date.now(),
): Promise<ClaimedHead> {
  const head = readHead(value);
  if (
    head.door.state !== "on" ||
    head.door.locatorCommitment !== knowledge.locatorCommitment ||
    (knowledge.anchor !== undefined && head.anchor !== knowledge.anchor)
  )
    throw Error("The statement is not of this door's room.");
  const signatures = (value as DoorHeadStatement).signatures;
  if (!Array.isArray(signatures) || signatures.length > head.members.length)
    throw Error("The room's statement is malformed.");
  const counted: DoorFreshness[] = [];
  for (const signature of signatures) {
    const read = await readSignature(head, signature, now);
    if (read && !counted.some((c) => c.member === read.member))
      counted.push(read);
  }
  if (counted.length < doorQuorum(head.members.length))
    throw Error("Too few of the room's members confirmed it recently.");
  return { ...head, signatures: counted };
}

/** The SHA-512 of a statement as carried, which the holder's hello signs. */
export async function statementDigest(statement: unknown): Promise<string> {
  return new Uint8Array(
    await crypto.subtle.digest(
      "SHA-512",
      new TextEncoder().encode(JSON.stringify(statement ?? null)),
    ),
  ).toHex();
}

/**
 * The coordinator's book of members' signatures for its current head: the
 * newest of each member, dropped when the head changes.
 */
export class DoorFreshnessBook {
  private head = "";
  private readonly signatures = new Map<string, DoorFreshness>();
  private waiters: (() => void)[] = [];

  /** Keep a member's signature over `view`'s head, once it verifies. */
  async add(view: RollingView, value: unknown, now = Date.now()) {
    if (view.door?.state !== "on" || view.doorStale) return false;
    const read = await readSignature(headOf(view), value, now);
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
  /** The statement of `view`, if enough members signed it recently. */
  statement(
    view: RollingView,
    now = Date.now(),
  ): DoorHeadStatement | undefined {
    if (this.head !== view.head || view.doorStale) return undefined;
    const signatures = [...this.signatures.values()].filter((s) =>
      fresh(s.at, now),
    );
    if (signatures.length < doorQuorum(view.members.length)) return undefined;
    return { ...headOf(view), signatures };
  }
  /** Wait until a statement of `view` is at hand. */
  async ready(
    view: RollingView,
    signal: AbortSignal,
  ): Promise<DoorHeadStatement> {
    for (;;) {
      const statement = this.statement(view);
      if (statement) return statement;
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
