import { isRollingDigest } from "./rollingGroupProtocol";
import { validGroupId } from "./privateGroupRoster";
import { isGroupIdentity, isSignature, rollingHash } from "./rollingGroupKeys";
import { VOLUNTEER_INTRO_MS } from "./volunteerLimits";
import { fromBase64Url } from "./doorSignaling";
import {
  messagePolicyRecord,
  type GroupMessagePolicy,
} from "./groupMessagePolicy";

export { validGroupId as validRollingRoomId };
export { ROLLING_VERSION, ROLLING_TEXT_BYTES } from "./rollingGroupProtocol";
export const ROLLING_GRANT_MS = VOLUNTEER_INTRO_MS;
export type RollingMember = Readonly<{
  identity: string;
  fingerprint: string;
  name?: string;
}>;
/** The words-and-PIN door's suite (spec section 4.1). A record naming any
 * other suite is refused: the member leaves rather than falls back. */
export const DOOR_RECORD_SUITE =
  "p2party/door/v1/cpace-ristretto255-3dh-mlkem1024";
/**
 * The certified state of a room's words-and-PIN door. `epoch` rises by one
 * with every change. While the door is on, the record holds the commitment to
 * the door's locator, the door key that proves a holder at the signaling
 * server (fresh each time the door turns on) and the member who turned it on.
 */
export type DoorRecord = Readonly<{
  state: "on" | "off";
  epoch: number;
  suite: typeof DOOR_RECORD_SUITE;
  /** SHA-512 of the locator, 128 lowercase hex; only while on. */
  locatorCommitment?: string;
  /** Ed25519 public key, unpadded base64url; only while on. */
  doorKey?: string;
  /** The member that turned the door on; only while on. */
  by?: string;
}>;
export class DoorSuiteUnknown extends Error {
  constructor() {
    super(
      "This room's door uses a cryptographic suite this browser does not know. Leave the room and open it in an updated browser.",
    );
    this.name = "DoorSuiteUnknown";
  }
}
/** 32 bytes as canonical unpadded base64url (43 characters). */
function isDoorKey(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    return fromBase64Url(value).length === 32;
  } catch {
    return false;
  }
}
export function doorRecord(value: unknown): DoorRecord {
  const raw = exact(value, [
    "state",
    "epoch",
    "suite",
    "locatorCommitment",
    "doorKey",
    "by",
  ]);
  const { state, epoch, suite, locatorCommitment, doorKey, by } = raw;
  if (suite !== DOOR_RECORD_SUITE) {
    if (typeof suite === "string") throw new DoorSuiteUnknown();
    throw Error("Invalid door record.");
  }
  if (
    (state !== "on" && state !== "off") ||
    typeof epoch !== "number" ||
    !Number.isSafeInteger(epoch) ||
    epoch < 1
  )
    throw Error("Invalid door record.");
  if (state === "off") {
    if (
      locatorCommitment !== undefined ||
      doorKey !== undefined ||
      by !== undefined
    )
      throw Error("A closed door holds no key or commitment.");
    return { state, epoch, suite };
  }
  if (
    typeof locatorCommitment !== "string" ||
    !/^[0-9a-f]{128}$/u.test(locatorCommitment) ||
    !isDoorKey(doorKey) ||
    !isGroupIdentity(by)
  )
    throw Error("An open door needs a key, a commitment and its opener.");
  return { state, epoch, suite, locatorCommitment, doorKey, by };
}
export function doorFields(d: DoorRecord) {
  return [
    "door",
    d.state,
    d.epoch,
    d.suite,
    d.locatorCommitment ?? "",
    d.doorKey ?? "",
    d.by ?? "",
  ];
}

export type RollingGenesis = {
  roomId: string;
  founder: RollingMember;
  retainSeats?: true;
  /** The door, when the switch was on at Create (epoch 1, by the founder). */
  door?: DoorRecord;
  /** Certified with the founding record and bound into its anchor. */
  messagePolicy: GroupMessagePolicy;
  signature: string;
};
type Position = { roomId: string; parent: string; epoch: number };
export type RollingGrant = Position & {
  host: string;
  member: RollingMember;
  nonce: string;
  issuedAt: number;
  expiresAt: number;
  /** The candidate came in through the words-and-PIN door of this epoch. */
  door?: number;
  signature: string;
};
/** A change to the room, before its proposer recorded the state it makes. */
export type RollingChange = Position &
  (
    | {
        type: "add";
        grant: RollingGrant;
        proof: string;
        /** A door entrant's signed consent to hold the door. */
        holding?: string;
      }
    | {
        type: "seat";
        member: string;
        /** The added member's signature over the head that names it. */
        proof: string;
      }
    | { type: "invitation"; ticket: string | null; reusable?: true }
    | { type: "handoff"; successor: string; retain?: true }
    | { type: "remove"; departed: string; retain?: true }
    | {
        type: "door";
        door: DoorRecord;
        /** The opener's signature over the open record, at this position. */
        consent?: string;
      }
  );
/**
 * A proposed change. `state` is the SHA-512 digest of the room state the
 * change makes (rollingGroupMembership.ts, `rollingStateDigest`): members
 * check it before they vote and whenever they apply a certificate, and the
 * head binds it, so a verifier can start at any head it trusts instead of
 * the founding record.
 */
export type RollingProposal = RollingChange & { state: string };
export type RollingVote = {
  voter: string;
  proposal: string;
  at: number;
  signature: string;
};
export type RollingDelegation = Readonly<{
  retain?: true;
  roomId: string;
  anchor: string;
  epoch: number;
  head: string;
  from: string;
  to: string;
  signature: string;
}>;
export type RollingCertificate = {
  proposal: RollingProposal;
  votes: RollingVote[];
  delegation?: RollingDelegation;
};
export type RollingChain = {
  genesis: RollingGenesis;
  certificates: RollingCertificate[];
};
export type RollingView = Readonly<{
  roomId: string;
  epoch: number;
  head: string;
  anchor: string;
  host: string;
  members: readonly RollingMember[];
  /**
   * Added, and yet to prove they learned it (a `seat` change). They vote on
   * nothing, count toward no quorum and receive no messages until the room
   * seats them; one that never takes its seat can be retired.
   */
  arriving?: readonly RollingMember[];
  paused?: readonly RollingMember[];
  retainSeats?: true;
  invitation?: string;
  invitationParent?: string;
  reusableInvitation?: true;
  /** The guest a one-use invitation added: the invitation is spent once
   * it takes its seat. */
  invitationGuest?: string;
  /** The current door record, once a door was ever turned on. */
  door?: DoorRecord;
  /** Members admitted through the door at its current epoch. */
  doorEntrants?: readonly string[];
  /**
   * A member left for good while the door was on: it knew the door's words
   * and perhaps its key. The door admits nobody until an eligible holder
   * turns it on again with new words and a new key, or it is closed.
   * Derived from the certified changes, never carried in a record.
   */
  doorStale?: true;
}>;

export function exact(value: unknown, allowed: string[]) {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("Unexpected membership record fields.");
  for (const k in value)
    if (!Object.hasOwn(value, k) || !allowed.includes(k))
      throw Error("Unexpected membership record fields.");
  return value as Record<string, unknown>;
}
export function rollingDisplayName(name: unknown): string | undefined {
  if (name !== undefined && (typeof name !== "string" || name.length > 128))
    throw Error("Invalid room display name.");
  const normalized = name?.normalize("NFC").trim();
  if (
    normalized &&
    ([...normalized].length > 32 ||
      /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(normalized))
  )
    throw Error("Use up to 32 visible characters for a display name.");
  return normalized || undefined;
}
export function rollingMember(value: unknown): RollingMember {
  const { identity, fingerprint, name } = exact(value, [
    "identity",
    "fingerprint",
    "name",
  ]);
  if (
    !isGroupIdentity(identity) ||
    !(typeof fingerprint === "string" && /^[0-9a-f]{64}$/.test(fingerprint))
  )
    throw Error("Invalid room identity or certificate pin.");
  const normalized = rollingDisplayName(name);
  return Object.freeze(
    normalized
      ? { identity, fingerprint, name: normalized }
      : { identity, fingerprint },
  );
}
export function memberFields(m: RollingMember) {
  return [m.identity, m.fingerprint, m.name ?? ""];
}
/** The same seat: identity, connection certificate and name. */
export const sameMember = (a: RollingMember, b: RollingMember) =>
  a.identity === b.identity &&
  a.fingerprint === b.fingerprint &&
  (a.name ?? "") === (b.name ?? "");
export function genesisRecord(value: unknown): RollingGenesis {
  const { roomId, founder, signature, retainSeats, messagePolicy, door } =
    exact(value, [
      "roomId",
      "founder",
      "signature",
      "retainSeats",
      "messagePolicy",
      "door",
    ]);
  if (
    !validGroupId(roomId) ||
    !isSignature(signature) ||
    (retainSeats !== undefined && retainSeats !== true)
  )
    throw Error("Invalid room genesis.");
  const member = rollingMember(founder);
  const opened = door === undefined ? undefined : doorRecord(door);
  if (
    opened &&
    (opened.state !== "on" ||
      opened.epoch !== 1 ||
      opened.by !== member.identity)
  )
    throw Error("A founding door is open, at epoch 1, by the founder.");
  return {
    roomId,
    founder: member,
    messagePolicy: messagePolicyRecord(messagePolicy),
    signature,
    ...(retainSeats && { retainSeats }),
    ...(opened && { door: opened }),
  };
}
export const validRollingTime = (v: unknown): v is number =>
  typeof v === "number" &&
  Number.isSafeInteger(v) &&
  v > 0 &&
  v <= 8640000000000000;
const positionKeys = ["roomId", "parent", "epoch"];
function position({
  roomId,
  parent,
  epoch,
}: Record<string, unknown>): Position {
  if (
    !validGroupId(roomId) ||
    !isRollingDigest(parent) ||
    typeof epoch !== "number" ||
    !Number.isSafeInteger(epoch) ||
    epoch < 1
  )
    throw Error("Invalid membership epoch.");
  return { roomId, parent, epoch };
}
export const positionFields = (p: Position) => [p.roomId, p.parent, p.epoch];
export function grantRecord(value: unknown): RollingGrant {
  const raw = exact(value, [
    ...positionKeys,
    "host",
    "member",
    "nonce",
    "issuedAt",
    "expiresAt",
    "door",
    "signature",
  ]);
  const { host, member, nonce, issuedAt, expiresAt, door, signature } = raw;
  if (
    !isGroupIdentity(host) ||
    !validGroupId(nonce) ||
    !validRollingTime(issuedAt) ||
    !validRollingTime(expiresAt) ||
    expiresAt <= issuedAt ||
    expiresAt - issuedAt > ROLLING_GRANT_MS ||
    (door !== undefined &&
      (typeof door !== "number" || !Number.isSafeInteger(door) || door < 1)) ||
    !isSignature(signature)
  )
    throw Error("Invalid room admission grant.");
  return {
    ...position(raw),
    host,
    member: rollingMember(member),
    nonce,
    issuedAt,
    expiresAt,
    ...(door !== undefined && { door: door as number }),
    signature,
  };
}
export function grantFields(g: Omit<RollingGrant, "signature">) {
  return [
    ...positionFields(g),
    g.host,
    memberFields(g.member),
    g.nonce,
    g.issuedAt,
    g.expiresAt,
    ...(g.door !== undefined ? ["via-door", g.door] : []),
  ];
}
export function proofFields(g: RollingGrant) {
  return [...grantFields(g), g.signature];
}
/** What an added member signs to take its seat: the head that names it. */
export function seatFields(p: Position & { member: string }) {
  return [...positionFields(p), p.member];
}
export function proposalRecord(value: unknown): RollingProposal {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("Invalid membership proposal.");
  for (const k in value)
    if (!Object.hasOwn(value, k))
      throw Error("Unexpected membership record fields.");
  const { state, ...change } = value as Record<string, unknown>;
  if (!isRollingDigest(state))
    throw Error("A proposed change records the room state it makes.");
  return { ...changeRecord(change), state };
}
export function changeRecord(value: unknown): RollingChange {
  if (!value || typeof value !== "object" || !("type" in value))
    throw Error("Invalid membership proposal.");
  if (value.type === "add") {
    const raw = exact(value, [
      ...positionKeys,
      "type",
      "grant",
      "proof",
      "holding",
    ]);
    if (
      !isSignature(raw.proof) ||
      (raw.holding !== undefined && !isSignature(raw.holding))
    )
      throw Error("Invalid candidate proof.");
    const grant = grantRecord(raw.grant);
    if (raw.holding !== undefined && grant.door === undefined)
      throw Error("Only a door entrant consents to hold the door.");
    return {
      ...position(raw),
      type: "add",
      grant,
      proof: raw.proof,
      ...(raw.holding !== undefined && { holding: raw.holding as string }),
    };
  }
  if (value.type === "seat") {
    const raw = exact(value, [...positionKeys, "type", "member", "proof"]);
    if (!isGroupIdentity(raw.member) || !isSignature(raw.proof))
      throw Error("Invalid seat proof.");
    return {
      ...position(raw),
      type: "seat",
      member: raw.member,
      proof: raw.proof,
    };
  }
  if (value.type === "door") {
    const raw = exact(value, [...positionKeys, "type", "door", "consent"]);
    const door = doorRecord(raw.door);
    if (
      (door.state === "on") !== (raw.consent !== undefined) ||
      (raw.consent !== undefined && !isSignature(raw.consent))
    )
      throw Error("An open door carries its opener's consent, a closed none.");
    return {
      ...position(raw),
      type: "door",
      door,
      ...(raw.consent !== undefined && { consent: raw.consent as string }),
    };
  }
  if (value.type === "invitation") {
    const reusable = "reusable" in value;
    const raw = exact(value, [
      ...positionKeys,
      "type",
      "ticket",
      ...(reusable ? ["reusable"] : []),
    ]);
    if (
      (reusable && (raw.reusable !== true || raw.ticket === null)) ||
      (raw.ticket !== null && !isRollingDigest(raw.ticket))
    )
      throw Error("Invalid private invitation commitment.");
    return {
      ...position(raw),
      type: "invitation",
      ticket: raw.ticket,
      ...(reusable && { reusable: true as const }),
    };
  }
  const retained = "retain" in value;
  if (retained && value.retain !== true) throw Error("Invalid retained seat.");
  const additional = retained ? ["retain"] : [];
  const retain = retained ? { retain: true as const } : {};
  if (value.type === "remove") {
    const raw = exact(value, [
      ...positionKeys,
      "type",
      "departed",
      ...additional,
    ]);
    if (!isGroupIdentity(raw.departed))
      throw Error("Invalid departed room member.");
    return {
      ...position(raw),
      type: "remove",
      departed: raw.departed,
      ...retain,
    };
  }
  const raw = exact(value, [
    ...positionKeys,
    "type",
    "successor",
    ...additional,
  ]);
  if (raw.type !== "handoff" || !isGroupIdentity(raw.successor))
    throw Error("Invalid host succession.");
  return {
    ...position(raw),
    type: "handoff",
    successor: raw.successor,
    ...retain,
  };
}
/** The digest of a proposed change alone, without the state it makes. */
export function rollingChangeId(value: RollingProposal) {
  const p = proposalRecord(value);
  return rollingHash("transition", [
    ...positionFields(p),
    p.type,
    ...((p.type === "handoff" || p.type === "remove") && p.retain
      ? ["retain-seat"]
      : []),
    ...(p.type === "invitation" && p.reusable ? ["reusable"] : []),
    ...(p.type === "add"
      ? [
          proofFields(p.grant),
          p.proof,
          ...(p.holding ? ["holding", p.holding] : []),
        ]
      : p.type === "door"
        ? [...doorFields(p.door), p.consent ?? ""]
        : p.type === "seat"
          ? [p.member, p.proof]
          : [
              p.type === "invitation"
                ? p.ticket
                : p.type === "handoff"
                  ? p.successor
                  : p.departed,
            ]),
  ]);
}
/**
 * A head: the digest of a change and of the room state it makes. Votes sign
 * it and the next change names it as its parent, so whoever holds a head
 * holds a commitment to the whole room at that head.
 */
export const rollingHead = (change: string, state: string) =>
  rollingHash("head", [change, state]);
/** The head a proposed change makes once it is certified. */
export async function rollingProposalId(value: RollingProposal) {
  return rollingHead(await rollingChangeId(value), value.state);
}
export function voteRecord(value: unknown): RollingVote {
  const { voter, proposal, at, signature } = exact(value, [
    "voter",
    "proposal",
    "at",
    "signature",
  ]);
  if (
    !isGroupIdentity(voter) ||
    !isRollingDigest(proposal) ||
    !validRollingTime(at) ||
    !isSignature(signature)
  )
    throw Error("Invalid membership vote.");
  return { voter, proposal, at, signature };
}
export const rollingMajority = (size: number) => Math.floor(size / 2) + 1;
