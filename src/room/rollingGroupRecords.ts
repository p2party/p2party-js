import { isRollingDigest } from "./rollingGroupProtocol";
import { validGroupId } from "./privateGroupRoster";
import { isGroupIdentity, isSignature, rollingHash } from "./rollingGroupKeys";
import { VOLUNTEER_INTRO_MS } from "./volunteerLimits";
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
export type RollingGenesis = {
  roomId: string;
  founder: RollingMember;
  retainSeats?: true;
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
  signature: string;
};
export type RollingProposal = Position &
  (
    | { type: "add"; grant: RollingGrant; proof: string }
    | { type: "invitation"; ticket: string | null; reusable?: true }
    | { type: "handoff"; successor: string; retain?: true }
    | { type: "remove"; departed: string; retain?: true }
  );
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
  paused?: readonly RollingMember[];
  retainSeats?: true;
  invitation?: string;
  invitationParent?: string;
  reusableInvitation?: true;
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
export function genesisRecord(value: unknown): RollingGenesis {
  const { roomId, founder, signature, retainSeats, messagePolicy } = exact(
    value,
    ["roomId", "founder", "signature", "retainSeats", "messagePolicy"],
  );
  if (
    !validGroupId(roomId) ||
    !isSignature(signature) ||
    (retainSeats !== undefined && retainSeats !== true)
  )
    throw Error("Invalid room genesis.");
  return {
    roomId,
    founder: rollingMember(founder),
    messagePolicy: messagePolicyRecord(messagePolicy),
    signature,
    ...(retainSeats && { retainSeats }),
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
    "signature",
  ]);
  const { host, member, nonce, issuedAt, expiresAt, signature } = raw;
  if (
    !isGroupIdentity(host) ||
    !validGroupId(nonce) ||
    !validRollingTime(issuedAt) ||
    !validRollingTime(expiresAt) ||
    expiresAt <= issuedAt ||
    expiresAt - issuedAt > ROLLING_GRANT_MS ||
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
  ];
}
export function proofFields(g: RollingGrant) {
  return [...grantFields(g), g.signature];
}
export function proposalRecord(value: unknown): RollingProposal {
  if (!value || typeof value !== "object" || !("type" in value))
    throw Error("Invalid membership proposal.");
  if (value.type === "add") {
    const raw = exact(value, [...positionKeys, "type", "grant", "proof"]);
    if (!isSignature(raw.proof)) throw Error("Invalid candidate proof.");
    return {
      ...position(raw),
      type: "add",
      grant: grantRecord(raw.grant),
      proof: raw.proof,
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
export function rollingProposalId(value: RollingProposal) {
  const p = proposalRecord(value);
  return rollingHash("transition", [
    ...positionFields(p),
    p.type,
    ...((p.type === "handoff" || p.type === "remove") && p.retain
      ? ["retain-seat"]
      : []),
    ...(p.type === "invitation" && p.reusable ? ["reusable"] : []),
    ...(p.type === "add"
      ? [proofFields(p.grant), p.proof]
      : [
          p.type === "invitation"
            ? p.ticket
            : p.type === "handoff"
              ? p.successor
              : p.departed,
        ]),
  ]);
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
