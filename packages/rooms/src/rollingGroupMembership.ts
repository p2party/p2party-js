import { isRollingDigest } from "./rollingGroupProtocol";
import {
  history,
  verified,
  bind,
  currentJournal,
  rollingContext,
  rollingContextFields,
  checkRollingContext,
  requireRollingMember,
  observeRollingView,
  rollingEpochKeys,
  type RollingEpochContext,
} from "./rollingGroupContext";
export {
  assertRollingView,
  rollingContext,
  rollingContextFields,
  checkRollingContext,
  requireRollingMember,
  observeRollingView,
  rollingEpochKeys,
  type RollingEpochContext,
} from "./rollingGroupContext";
import {
  checkRollingLossEvidence,
  verifyRollingDisconnect,
  type RollingDisconnect,
  type RollingProbe,
  type RollingLoss,
} from "./rollingGroupLiveness";
export {
  signRollingProbe,
  verifyRollingProbe,
  signRollingLoss,
  verifyRollingLoss,
  signRollingAlive,
  verifyRollingAlive,
  signRollingDisconnect,
  verifyRollingDisconnect,
  ROLLING_PROBE_GRACE_MS,
  ROLLING_PROBE_TTL_MS,
  type RollingProbe,
  type RollingLoss,
  type RollingAlive,
  type RollingDisconnect,
} from "./rollingGroupLiveness";
import {
  GROUP_MESSAGE_POLICY,
  messagePolicyFields,
  messagePolicyRecord,
  type GroupMessagePolicy,
} from "./groupMessagePolicy";
import {
  isGroupIdentity,
  isSignature,
  rollingBytes,
  rollingHash,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import {
  validRollingRoomId,
  ROLLING_GRANT_MS,
  exact,
  rollingMember,
  memberFields,
  genesisRecord,
  grantRecord,
  grantFields,
  proofFields,
  seatFields,
  proposalRecord,
  rollingChangeId,
  rollingHead,
  rollingProposalId,
  voteRecord,
  rollingMajority,
  doorFields,
  doorRecord,
  DOOR_RECORD_SUITE,
  type DoorRecord,
  type RollingMember,
  type RollingChain,
  type RollingChange,
  type RollingGenesis,
  type RollingView,
  type RollingGrant,
  type RollingProposal,
  type RollingVote,
  type RollingCertificate,
  type RollingDelegation,
} from "./rollingGroupRecords";
import { randomBytes } from "@p2party/crypto";
export {
  DOOR_RECORD_SUITE,
  DoorSuiteUnknown,
  doorRecord,
  type DoorRecord,
} from "./rollingGroupRecords";
export { createRollingSigner, type RollingSigner } from "./rollingGroupKeys";
export { ROLLING_VERSION, ROLLING_TEXT_BYTES } from "./rollingGroupProtocol";
export {
  validRollingRoomId,
  ROLLING_GRANT_MS,
  rollingMember,
  rollingDisplayName,
  rollingProposalId,
  rollingMajority,
  type RollingMember,
  type RollingGenesis,
  type RollingChain,
  type RollingChange,
  type RollingView,
  type RollingGrant,
  type RollingProposal,
  type RollingVote,
  type RollingCertificate,
  type RollingDelegation,
} from "./rollingGroupRecords";

function next(view: RollingView) {
  history(view);
  if (!Number.isSafeInteger(view.epoch + 1))
    throw Error("The next epoch is not representable.");
  return { roomId: view.roomId, parent: view.head, epoch: view.epoch + 1 };
}
function context(
  view: RollingView,
  p: { roomId: string; parent: string; epoch: number },
) {
  const wanted = next(view);
  if (
    p.roomId !== wanted.roomId ||
    p.parent !== wanted.parent ||
    p.epoch !== wanted.epoch
  )
    throw Error(
      "The membership change does not extend the current room epoch.",
    );
}
function genesisFields(
  roomId: string,
  member: RollingMember,
  policy: GroupMessagePolicy,
  retainSeats?: true,
  door?: DoorRecord,
) {
  return [
    roomId,
    memberFields(member),
    ...(retainSeats ? ["retain-seats"] : []),
    messagePolicyFields(policy),
    ...(door ? [doorFields(door)] : []),
  ];
}
/** The door a founder turns on at Create: epoch 1, by the founder. */
export function foundingDoor(
  founder: string,
  locatorCommitment: string,
  doorKey: string,
): DoorRecord {
  return doorRecord({
    state: "on",
    epoch: 1,
    suite: DOOR_RECORD_SUITE,
    locatorCommitment,
    doorKey,
    by: founder,
  });
}
export async function createRollingGenesis(
  roomId: string,
  founder: RollingMember,
  signer: RollingSigner,
  retainSeats = true,
  door?: DoorRecord,
): Promise<RollingChain> {
  const member = rollingMember(founder);
  if (!validRollingRoomId(roomId) || member.identity !== signer.identity)
    throw Error("Invalid founding room identity.");
  const seats = retainSeats ? { retainSeats: true as const } : {};
  const opened = door && doorRecord(door);
  if (
    opened &&
    (opened.state !== "on" ||
      opened.epoch !== 1 ||
      opened.by !== member.identity)
  )
    throw Error("A founding door is open, at epoch 1, by the founder.");
  const messagePolicy = GROUP_MESSAGE_POLICY;
  const fields = genesisFields(
    roomId,
    member,
    messagePolicy,
    seats.retainSeats,
    opened,
  );
  bind(signer, await rollingHash("genesis", fields));
  const signature = await signer.sign(rollingBytes("founder", fields));
  return {
    genesis: {
      roomId,
      founder: member,
      messagePolicy,
      signature,
      ...seats,
      ...(opened && { door: opened }),
    },
    certificates: [],
  };
}
export async function verifyRollingGenesis(
  value: unknown,
  expectedAnchor?: string,
) {
  // genesisRecord rejects a missing policy or any other suite.
  const g = genesisRecord(value);
  const fields = genesisFields(
    g.roomId,
    g.founder,
    g.messagePolicy,
    g.retainSeats,
    g.door,
  );
  const anchor = await rollingHash("genesis", fields);
  if (expectedAnchor !== undefined && anchor !== expectedAnchor)
    throw Error("This chain has a different founding contact.");
  await verifyRollingSignature(
    g.founder.identity,
    rollingBytes("founder", fields),
    g.signature,
  );
  return verified(
    {
      roomId: g.roomId,
      host: g.founder.identity,
      epoch: 0,
      head: anchor,
      anchor,
      members: [g.founder],
      ...(g.retainSeats && { retainSeats: true as const }),
      ...(g.door && { door: g.door, doorEntrants: [] }),
    },
    {
      retired: new Set(),
      retiredPins: new Set(),
    },
  );
}

function eligible(view: RollingView, member: RollingMember) {
  const h = history(view);
  if (
    view.paused?.some(
      (seat) =>
        (seat.identity === member.identity ||
          seat.fingerprint === member.fingerprint) &&
        (seat.identity !== member.identity ||
          seat.fingerprint !== member.fingerprint ||
          seat.name !== member.name),
    ) ||
    view.arriving?.some(
      (seat) =>
        seat.identity === member.identity ||
        seat.fingerprint === member.fingerprint,
    ) ||
    h.active.has(member.identity) ||
    h.pins.has(member.fingerprint) ||
    h.retired.has(member.identity) ||
    h.retiredPins.has(member.fingerprint)
  )
    throw Error("Use a fresh identity and certificate for this seat.");
}
const grantClockToleranceMs = 30_000;
function inWindow(g: RollingGrant, at: number) {
  // The host signs the grant on its clock. Guests and voters use their own.
  if (
    at < g.issuedAt - grantClockToleranceMs ||
    at >= g.expiresAt + grantClockToleranceMs
  )
    throw Error("The guest authorization is outside its time window.");
}
function checkDoorGrant(view: RollingView, door?: number) {
  if (
    door !== undefined &&
    (view.door?.state !== "on" || view.door.epoch !== door || view.doorStale)
  )
    throw Error("The room's door is not open for this admission.");
}
async function checkGrant(view: RollingView, g: RollingGrant) {
  context(view, g);
  eligible(view, g.member);
  if (g.host !== view.host)
    throw Error("Only the current coordinator can authorize an addition.");
  checkDoorGrant(view, g.door);
  await verifyRollingSignature(
    view.host,
    rollingBytes("authorize-add", grantFields(g)),
    g.signature,
  );
}
export async function authorizeRollingJoin(
  view: RollingView,
  candidate: RollingMember,
  hostSigner: RollingSigner,
  /** The candidate came in through the door of this epoch. */
  door?: number,
): Promise<RollingGrant> {
  const at = next(view),
    member = rollingMember(candidate);
  if (view.host !== hostSigner.identity)
    throw Error("Only the current coordinator can authorize an addition.");
  eligible(view, member);
  checkDoorGrant(view, door);
  currentJournal(hostSigner, view);
  const issuedAt = Date.now();
  const grant = {
    ...at,
    host: view.host,
    member,
    nonce: randomBytes(16).toHex(),
    issuedAt,
    expiresAt: issuedAt + ROLLING_GRANT_MS,
    ...(door !== undefined && { door }),
  };
  return {
    ...grant,
    signature: await hostSigner.sign(
      rollingBytes("authorize-add", grantFields(grant)),
    ),
  };
}
/** What a door entrant signs to consent to hold the door: bound to the
 * room, this position and the door record of its admission, so it never
 * counts at another epoch or for another door. */
function holdingBytes(view: RollingView, member: string) {
  const at = next(view),
    door = view.door;
  if (door?.state !== "on") throw Error("The room's door is not open.");
  return rollingBytes("hold-door", [
    view.anchor,
    at.roomId,
    at.parent,
    at.epoch,
    door.epoch,
    door.locatorCommitment,
    door.doorKey,
    member,
  ]);
}
/**
 * The candidate's proof for its grant. A door entrant that agreed to hold
 * the door when no other holder is online (the app shows the one-line
 * disclosure first) passes `holdDoor`; only then is it an eligible holder.
 */
export async function proveRollingJoin(
  view: RollingView,
  value: RollingGrant,
  candidateSigner: RollingSigner,
  holdDoor = false,
): Promise<Extract<RollingProposal, { type: "add" }>> {
  const grant = grantRecord(value);
  await checkGrant(view, grant);
  inWindow(grant, Date.now());
  if (grant.member.identity !== candidateSigner.identity)
    throw Error("This authorization belongs to a different candidate.");
  if (holdDoor && grant.door === undefined)
    throw Error("Only a door entrant can hold the door.");
  currentJournal(candidateSigner, view);
  const proof = await candidateSigner.sign(
    rollingBytes("accept-add", proofFields(grant)),
  );
  const holding = holdDoor
    ? await candidateSigner.sign(holdingBytes(view, candidateSigner.identity))
    : undefined;
  return propose(view, {
    ...next(view),
    type: "add",
    grant,
    proof,
    ...(holding && { holding }),
  });
}
/** The seat of a member the room has added and not yet heard from. */
const arrivingSeat = (view: RollingView, id: string) =>
  view.arriving?.find((m) => m.identity === id);
/**
 * An added member proves it learned of its admission: it signs the room's
 * head, which names it. The room certifies that proof as the member's seat.
 * Until then the member is only arriving: it votes on nothing and counts
 * toward no quorum, so a member that never learns it was added blocks
 * nothing, however small the room.
 */
export async function proveRollingSeat(
  view: RollingView,
  memberSigner: RollingSigner,
): Promise<Extract<RollingProposal, { type: "seat" }>> {
  if (!arrivingSeat(view, memberSigner.identity))
    throw Error("Only a member the room has added can take its seat.");
  currentJournal(memberSigner, view);
  const seat = {
    ...next(view),
    type: "seat" as const,
    member: memberSigner.identity,
  };
  return propose(view, {
    ...seat,
    proof: await memberSigner.sign(rollingBytes("take-seat", seatFields(seat))),
  });
}
function departurePosition(view: RollingView) {
  const at = next(view);
  if (view.members.length < 2)
    throw Error("A departure needs a remaining room member.");
  return at;
}
function handoffChange(
  view: RollingView,
  successor?: string,
  retain = false,
): Extract<RollingChange, { type: "handoff" }> {
  const at = departurePosition(view);
  if (successor === undefined) {
    for (const m of view.members)
      if (
        m.identity !== view.host &&
        (successor === undefined || m.identity < successor)
      )
        successor = m.identity;
  }
  if (
    !successor ||
    successor === view.host ||
    !history(view).active.has(successor)
  )
    throw Error("Handoff requires a different current member as successor.");
  return { ...at, type: "handoff", successor, ...(retain && { retain: true }) };
}
export async function rollingHandoff(
  view: RollingView,
  successor?: string,
  retain = false,
) {
  return propose(view, handoffChange(view, successor, retain));
}
function departureChange(
  view: RollingView,
  departed: string,
  retain = false,
): Extract<RollingChange, { type: "remove" }> {
  if (arrivingSeat(view, departed)) {
    // Nobody took this seat, so there is nothing to keep for a return.
    if (retain) throw Error("A seat nobody took cannot be kept.");
    return { ...next(view), type: "remove", departed };
  }
  const at = departurePosition(view);
  if (departed === view.host || !history(view).active.has(departed))
    throw Error("Removal requires a current non-coordinator member.");
  return { ...at, type: "remove", departed, ...(retain && { retain: true }) };
}
export async function rollingDeparture(
  view: RollingView,
  departed: string,
  retain = false,
) {
  return propose(view, departureChange(view, departed, retain));
}
function invitationChange(
  view: RollingView,
  ticket: string | null,
  reusable = false,
): Extract<RollingChange, { type: "invitation" }> {
  if (
    (reusable && !ticket) ||
    (ticket !== null && !isRollingDigest(ticket)) ||
    ticket === (view.invitation ?? null)
  )
    throw Error("The new invitation must change the certified commitment.");
  return {
    ...next(view),
    type: "invitation",
    ticket,
    ...(reusable && { reusable: true as const }),
  };
}
export async function rollingInvitation(
  view: RollingView,
  ticket: string | null,
  reusable = false,
) {
  return propose(view, invitationChange(view, ticket, reusable));
}
/**
 * A change of the room's door (spec section 4.1): the epoch rises by one, an
 * open door names a key, a commitment and a current member that opened it,
 * and only an open door can be closed. Turning an open door on again rotates
 * its words and key.
 */
export function nextDoor(
  view: RollingView,
  door: Omit<DoorRecord, "epoch" | "suite">,
): DoorRecord {
  return doorRecord({
    ...door,
    epoch: (view.door?.epoch ?? 0) + 1,
    suite: DOOR_RECORD_SUITE,
  });
}
/** What the member an open door names signs: its consent to be the door's
 * holder, bound to the anchor, this position and the whole record. */
function openDoorBytes(view: RollingView, door: DoorRecord) {
  const at = next(view);
  return rollingBytes("open-door", [
    view.anchor,
    at.roomId,
    at.parent,
    at.epoch,
    doorFields(door),
  ]);
}
/** The opener's consent to the door it turns on, signed with its certified
 * group identity. Nobody can open a door in another member's name. */
export async function signDoorConsent(
  view: RollingView,
  door: DoorRecord,
  signer: RollingSigner,
): Promise<string> {
  if (door.state !== "on" || door.by !== signer.identity)
    throw Error("Only the member an open door names consents to it.");
  return signer.sign(openDoorBytes(view, door));
}
export async function rollingDoor(
  view: RollingView,
  door: Omit<DoorRecord, "epoch" | "suite">,
  consent?: string,
): Promise<Extract<RollingProposal, { type: "door" }>> {
  const record = nextDoor(view, door);
  const p = {
    ...next(view),
    type: "door" as const,
    door: record,
    ...(consent !== undefined && { consent }),
  };
  await checkDoorChange(view, p);
  return propose(view, p);
}
async function checkDoorChange(
  view: RollingView,
  p: Extract<RollingChange, { type: "door" }>,
) {
  const door = p.door;
  if (door.state === "on") {
    if (!p.consent) throw Error("An open door needs its opener's consent.");
    // Turning the door on exposes its holder to the operator and the
    // coordinator to everyone who enters by it: the coordinator proposes
    // it, holds it and signs its consent. Anyone may close it.
    if (door.by !== view.host)
      throw Error("Only the coordinator turns the door on, and holds it.");
    await verifyRollingSignature(
      door.by!,
      openDoorBytes(view, door),
      p.consent,
    );
  } else if (p.consent !== undefined)
    throw Error("A closed door carries no consent.");
  if (door.epoch !== (view.door?.epoch ?? 0) + 1)
    throw Error("A door change raises the door epoch by one.");
  if (door.state === "off" && view.door?.state !== "on")
    throw Error("Only an open door can be closed.");
  if (
    door.state === "on" &&
    view.door?.state === "on" &&
    (door.doorKey === view.door.doorKey ||
      door.locatorCommitment === view.door.locatorCommitment)
  )
    throw Error("A door turned on again gets new words and a new key.");
}
/** A proposed change is one this room can make, and the state it records
 * is the state it makes: what a member checks before it votes for a change
 * and whenever it applies a certificate. */
async function checkProposal(view: RollingView, p: RollingProposal) {
  context(view, p);
  await checkChange(view, p);
  if (p.state !== (await stateDigest(after(view, p))))
    throw Error("The change records another room state than the one it makes.");
}
async function checkChange(view: RollingView, p: RollingChange) {
  if (p.type === "door") {
    await checkDoorChange(view, p);
    return;
  }
  if (p.type === "handoff") {
    handoffChange(view, p.successor, p.retain);
    return;
  }
  if (p.type === "remove") {
    departureChange(view, p.departed, p.retain);
    return;
  }
  if (p.type === "invitation") {
    invitationChange(view, p.ticket, p.reusable);
    return;
  }
  if (p.type === "seat") {
    if (!arrivingSeat(view, p.member))
      throw Error("Only a member the room has added can take its seat.");
    await verifyRollingSignature(
      p.member,
      rollingBytes("take-seat", seatFields(p)),
      p.proof,
    );
    return;
  }
  await checkGrant(view, p.grant);
  await verifyRollingSignature(
    p.grant.member.identity,
    rollingBytes("accept-add", proofFields(p.grant)),
    p.proof,
  );
  if (p.holding !== undefined)
    await verifyRollingSignature(
      p.grant.member.identity,
      holdingBytes(view, p.grant.member.identity),
      p.holding,
    );
}
export async function verifyRollingProposal(
  view: RollingView,
  value: unknown,
): Promise<RollingProposal> {
  const p = proposalRecord(value);
  await checkProposal(view, p);
  if (p.type === "add") inWindow(p.grant, Date.now());
  return p;
}

function canVote(view: RollingView, voter: string) {
  if (!history(view).active.has(voter))
    throw Error("Only eligible previous members can cast votes.");
}
function voteFields(v: { voter: string; proposal: string; at: number }) {
  return [v.proposal, v.voter, v.at];
}
function checkVote(
  view: RollingView,
  p: RollingProposal,
  head: string,
  v: RollingVote,
) {
  canVote(view, v.voter);
  if (v.proposal !== head)
    throw Error("The vote belongs to a different change.");
  if (p.type === "add") inWindow(p.grant, v.at);
}
const checkVoteSignature = (v: RollingVote) =>
  verifyRollingSignature(
    v.voter,
    rollingBytes("vote", voteFields(v)),
    v.signature,
  );
export async function verifyRollingVote(
  view: RollingView,
  proposal: RollingProposal,
  value: unknown,
): Promise<RollingVote> {
  const p = proposalRecord(proposal),
    v = voteRecord(value);
  await checkProposal(view, p);
  checkVote(view, p, await rollingProposalId(p), v);
  await checkVoteSignature(v);
  return v;
}
export type RollingVoter = {
  vote(
    view: RollingView,
    proposal: RollingProposal,
    options?: {
      hostDisconnected?: boolean;
      disconnectedMember?: string;
      /** A disconnect signed by a member whose own direct link to the
       * departing member dropped, usually the coordinator. Enough to pause
       * the seat (retain), never to retire it. */
      observedDisconnect?: RollingDisconnect;
      signedLeave?: RollingLeave;
      selfDeparture?: boolean;
      challenge?: RollingProbe;
      challengeUnanswered?: string;
      lossEvidence?: readonly RollingLoss[];
    },
  ): Promise<RollingVote>;
};
type DepartureProposal = Extract<
  RollingProposal,
  { type: "remove" | "handoff" }
>;
export type RollingLeave = RollingEpochContext &
  Readonly<{
    from: string;
    signature: string;
    proposal: DepartureProposal;
    vote: RollingVote;
  }>;
const departing = (
  v: RollingView,
  p: Extract<RollingChange, { type: "remove" | "handoff" }>,
) => (p.type === "handoff" ? v.host : p.departed);
export async function signRollingLeave(
  view: RollingView,
  signer: RollingSigner,
  successor?: string,
): Promise<RollingLeave> {
  const c = rollingContext(view),
    from = requireRollingMember(view, signer.identity);
  observeRollingView(signer, view);
  const proposal =
    from === view.host
      ? await rollingHandoff(view, successor)
      : await rollingDeparture(view, from);
  const vote = await createRollingVoter(signer).vote(view, proposal, {
    selfDeparture: true,
  });
  const signature = await signer.sign(
    rollingBytes("withdraw-room-member", [
      ...rollingContextFields(c),
      from,
      vote.proposal,
    ]),
  );
  return Object.freeze({ ...c, from, signature, proposal, vote });
}
export async function verifyRollingLeave(
  view: RollingView,
  value: unknown,
): Promise<RollingLeave> {
  const raw = exact(value, [
    ...rollingEpochKeys,
    "from",
    "signature",
    "proposal",
    "vote",
  ]);
  const c = checkRollingContext(view, raw),
    from = requireRollingMember(view, raw.from);
  const proposal = proposalRecord(raw.proposal),
    { signature } = raw;
  if (
    (proposal.type !== "handoff" && proposal.type !== "remove") ||
    proposal.retain ||
    departing(view, proposal) !== from ||
    !isSignature(signature)
  )
    throw Error("Invalid voluntary departure signature or member.");
  const vote = await verifyRollingVote(view, proposal, raw.vote);
  if (vote.voter !== from)
    throw Error(
      "A voluntary departure requires the leaving member's own reserved vote.",
    );
  await verifyRollingSignature(
    from,
    rollingBytes("withdraw-room-member", [
      ...rollingContextFields(c),
      from,
      vote.proposal,
    ]),
    signature,
  );
  return Object.freeze({ ...c, from, signature, proposal, vote });
}

// In a two-person roster the standby's exclusive vote is indispensable to
// every transition. Only that standby can exercise the coordinator's grant.
export async function signRollingStandby(
  view: RollingView,
  signer: RollingSigner,
  retain = false,
): Promise<RollingDelegation> {
  const c = rollingContext(view);
  if (view.members.length !== 2 || signer.identity !== view.host)
    throw Error(
      "Only the coordinator of a two-person roster can delegate its succession.",
    );
  observeRollingView(signer, view);
  const p = await rollingHandoff(view, undefined, retain),
    from = view.host,
    to = p.successor;
  const signature = await signer.sign(
    rollingBytes("pair-standby-handoff", [
      ...rollingContextFields(c),
      from,
      to,
      await rollingProposalId(p),
    ]),
  );
  return Object.freeze({
    ...c,
    from,
    to,
    signature,
    ...(retain && { retain: true as const }),
  });
}
export async function verifyRollingStandby(
  view: RollingView,
  value: unknown,
): Promise<RollingDelegation> {
  const retain = !!(value && typeof value === "object" && "retain" in value);
  const raw = exact(value, [
      ...rollingEpochKeys,
      "from",
      "to",
      "signature",
      ...(retain ? ["retain"] : []),
    ]),
    c = checkRollingContext(view, raw);
  const { from, to, signature } = raw;
  if (
    view.members.length !== 2 ||
    (retain && raw.retain !== true) ||
    from !== view.host ||
    !isGroupIdentity(to) ||
    !isSignature(signature)
  )
    throw Error("Invalid two-person coordinator delegation.");
  const p = await rollingHandoff(view, to, retain);
  await verifyRollingSignature(
    view.host,
    rollingBytes("pair-standby-handoff", [
      ...rollingContextFields(c),
      from,
      to,
      await rollingProposalId(p),
    ]),
    signature,
  );
  return Object.freeze({
    ...c,
    from: view.host,
    to,
    signature,
    ...(retain && { retain: true as const }),
  });
}
const voters = new WeakMap<RollingSigner, RollingVoter>();
export function createRollingVoter(signer: RollingSigner): RollingVoter {
  const existing = voters.get(signer);
  if (existing) return existing;
  const voter: RollingVoter = {
    async vote(view, value, options) {
      const p = proposalRecord(value);
      await checkProposal(view, p);
      canVote(view, signer.identity);
      const id = await rollingProposalId(p);
      // Retiring a seat nobody took needs no observed disconnect: its
      // member never proved it was here.
      if (
        (p.type === "handoff" || p.type === "remove") &&
        !arrivingSeat(view, departing(view, p))
      ) {
        const leaveId = departing(view, p);
        if (leaveId === signer.identity) {
          if (p.retain || options?.selfDeparture !== true)
            throw Error(
              "Only an explicit voluntary departure can reserve the departing member's vote.",
            );
        } else {
          // Pause on disconnect: a kept seat needs no liveness proof, but it
          // needs an observed disconnect, this voter's own or one signed for
          // this head by a member that had a direct link. The member keeps
          // the seat until it returns or chooses Leave.
          const observed =
            p.type === "handoff"
              ? options?.hostDisconnected === true
              : options?.disconnectedMember === p.departed ||
                (!!p.retain &&
                  !!options?.observedDisconnect &&
                  (
                    await verifyRollingDisconnect(
                      view,
                      options.observedDisconnect,
                    )
                  ).departed === p.departed);
          if (!observed && options?.signedLeave) {
            const notice = await verifyRollingLeave(view, options.signedLeave);
            if (notice.from !== leaveId || notice.vote.proposal !== id)
              throw Error(
                "Observe this member disconnect or verify its signed departure for this exact change.",
              );
          } else if (
            !observed &&
            p.type === "remove" &&
            options?.challenge &&
            options.challengeUnanswered === leaveId &&
            options.lossEvidence
          ) {
            await checkRollingLossEvidence(
              view,
              signer.identity,
              leaveId,
              options.challenge,
              options.lossEvidence,
            );
          } else if (!observed) {
            throw Error(
              "Observe this member disconnect, verify its signed departure, or corroborate an unanswered challenge for this ordinary member.",
            );
          }
        }
      }
      const at = Date.now();
      if (p.type === "add") inWindow(p.grant, at);
      const journal = currentJournal(signer, view);
      let locked = journal.lock;
      if (locked && p.epoch <= locked.epoch) {
        if (
          p.epoch !== locked.epoch ||
          p.parent !== locked.parent ||
          id !== locked.proposal
        )
          throw Error("This key has already voted for this or a later epoch.");
      } else {
        locked = { epoch: p.epoch, parent: p.parent, proposal: id, at };
        journal.lock = locked;
      }
      if (locked.result) return locked.result;
      // Reserve synchronously before invoking the signer, including when calls
      // overlap or native signing fails. Retry only the exact recorded choice.
      const fields = { voter: signer.identity, proposal: id, at: locked.at };
      const reservation = locked;
      locked.result = Promise.resolve()
        .then(async () =>
          Object.freeze({
            ...fields,
            signature: await signer.sign(
              rollingBytes("vote", voteFields(fields)),
            ),
          }),
        )
        .catch((error: unknown) => {
          reservation.result = undefined;
          throw error;
        });
      return locked.result;
    },
  };
  voters.set(signer, voter);
  return voter;
}

/** A room at a head, less the head: what a change makes of the room before
 * it, and what a head commits to. */
type RoomState = {
  room: Omit<RollingView, "head">;
  retired: ReadonlySet<string>;
  retiredPins: ReadonlySet<string>;
};
/** The room a checked change makes of `view`. */
function after(view: RollingView, p: RollingChange): RoomState {
  const h = history(view);
  let paused = view.paused,
    arriving = view.arriving,
    retired = h.retired,
    retiredPins = h.retiredPins,
    host = view.host,
    members: RollingMember[];
  // A seat nobody took: its member was never given the room's secrets.
  const untaken =
    p.type === "remove" ? arrivingSeat(view, p.departed) : undefined;
  // A one-use invitation admits one guest. It stays certified until that
  // guest takes its seat, so a guest whose admission never reached it
  // returns by the same link. It is spent when the seat is taken or
  // retired; another addition meanwhile (through a door, or a paused member
  // returning) leaves it to its guest. Before it has a guest, any addition
  // spends it, as before.
  const guest =
    p.type === "add" &&
    p.grant.door === undefined &&
    !!view.invitation &&
    !view.reusableInvitation &&
    !view.invitationGuest &&
    !paused?.some((m) => m.identity === p.grant.member.identity)
      ? p.grant.member.identity
      : undefined;
  const spent =
    view.invitationGuest !== undefined &&
    ((p.type === "seat" && p.member === view.invitationGuest) ||
      untaken?.identity === view.invitationGuest);
  const invitation =
    p.type === "invitation"
      ? p.ticket
      : spent ||
          (p.type === "add" &&
            !view.reusableInvitation &&
            !guest &&
            !view.invitationGuest)
        ? undefined
        : view.invitation;
  const invitationGuest =
    p.type === "invitation" || !invitation
      ? undefined
      : (guest ?? view.invitationGuest);
  const reusableInvitation =
    p.type === "invitation" ? p.reusable : view.reusableInvitation;
  const invitationParent =
    p.type === "invitation" ? p.parent : view.invitationParent;
  const door = p.type === "door" ? p.door : view.door;
  let doorEntrants = p.type === "door" ? [] : [...(view.doorEntrants ?? [])];
  // Every member holds the door's words, and eligible holders its key. One
  // that leaves for good takes them along: the door admits nobody until it
  // is turned on again with new words and a new key (or closed).
  const doorStale =
    p.type === "door"
      ? false
      : !!view.doorStale ||
        (view.door?.state === "on" &&
          (p.type === "remove" || p.type === "handoff") &&
          !p.retain &&
          !untaken);
  if (p.type === "invitation" || p.type === "door") members = [...view.members];
  else if (p.type === "add") {
    // Only an entrant that signed its consent can be made the holder.
    if (
      p.holding !== undefined &&
      p.grant.door !== undefined &&
      p.grant.door === view.door?.epoch
    )
      doorEntrants.push(p.grant.member.identity);
    // A paused member took its seat before it went, and returns to it. A
    // newcomer is added and not yet seated: see proveRollingSeat.
    const returning = paused?.some(
      (m) => m.identity === p.grant.member.identity,
    );
    members = returning ? [...view.members, p.grant.member] : [...view.members];
    if (!returning) arriving = [...(arriving ?? []), p.grant.member];
    paused = paused?.filter((m) => m.identity !== p.grant.member.identity);
  } else if (p.type === "seat") {
    const taken = arrivingSeat(view, p.member)!;
    members = [...view.members, taken];
    arriving = arriving!.filter((m) => m !== taken);
  } else if (untaken) {
    members = [...view.members];
    arriving = arriving!.filter((m) => m !== untaken);
    retired = new Set(retired).add(untaken.identity);
    retiredPins = new Set(retiredPins).add(untaken.fingerprint);
    doorEntrants = doorEntrants.filter((id) => id !== untaken.identity);
  } else {
    const leaving = departing(view, p),
      member = h.active.get(leaving)!;
    if (p.retain) paused = [...(paused ?? []), member];
    else {
      retired = new Set(retired).add(leaving);
      retiredPins = new Set(retiredPins).add(member.fingerprint);
    }
    members = view.members.filter((m) => m.identity !== leaving);
    if (p.type === "handoff") host = p.successor;
    if (!p.retain) doorEntrants = doorEntrants.filter((id) => id !== leaving);
  }
  return {
    room: {
      roomId: view.roomId,
      epoch: p.epoch,
      anchor: view.anchor,
      host,
      members,
      ...(arriving?.length && { arriving }),
      ...(paused?.length && { paused }),
      ...((view.retainSeats ||
        ((p.type === "handoff" || p.type === "remove") && p.retain)) && {
        retainSeats: true as const,
      }),
      ...(invitation && {
        invitation,
        invitationParent,
        ...(reusableInvitation && { reusableInvitation }),
        ...(invitationGuest && { invitationGuest }),
      }),
      ...(door && { door, doorEntrants: Object.freeze(doorEntrants) }),
      ...(doorStale && { doorStale: true as const }),
    },
    retired,
    retiredPins,
  };
}
/** The verified view a certified change makes of `view`. */
function advance(view: RollingView, p: RollingProposal, head: string) {
  const { room, retired, retiredPins } = after(view, p);
  return verified(
    { ...room, head },
    { retired, retiredPins },
    history(view).lineage,
  );
}

/**
 * The canonical encoding of a room's state: ordered fields only, as every
 * signed record here. It holds what a verifier needs to check the changes
 * that follow: the members with their connection certificates, in the order
 * they joined; the coordinator; seats added and not yet taken; paused seats;
 * whether seats are retained;
 * the certified invitation; the door record, its entrants and whether it is
 * stale; the identities and certificates that may never return; the
 * message policy; and the guest a one-use invitation has added and not yet
 * seated.
 */
function stateFields({ room, retired, retiredPins }: RoomState) {
  return [
    room.roomId,
    room.anchor,
    room.epoch,
    room.host,
    room.members.map(memberFields),
    (room.arriving ?? []).map(memberFields),
    (room.paused ?? []).map(memberFields),
    !!room.retainSeats,
    room.invitation ?? null,
    room.invitationParent ?? null,
    !!room.reusableInvitation,
    room.door ? doorFields(room.door) : null,
    [...(room.doorEntrants ?? [])],
    !!room.doorStale,
    [...retired],
    [...retiredPins],
    messagePolicyFields(GROUP_MESSAGE_POLICY),
    room.invitationGuest ?? null,
  ];
}
const stateDigest = (state: RoomState) =>
  rollingHash("state", stateFields(state));
/** Record the state a change makes: what its proposer sends to be voted. */
async function propose<Change extends RollingChange>(
  view: RollingView,
  change: Change,
): Promise<Change & { state: string }> {
  return { ...change, state: await stateDigest(after(view, change)) };
}
const stateOf = (view: RollingView): RoomState => {
  const { retired, retiredPins } = history(view);
  return { room: view, retired, retiredPins };
};
/** The SHA-512 digest of a verified view's state: what the change that
 * made its head recorded. */
export const rollingStateDigest = (view: RollingView) =>
  stateDigest(stateOf(view));

/**
 * What a proof that starts at a head carries of it: the digest of the
 * change that made the head, and the room's state there. The head is the
 * digest of the two ({@link rollingHead}), so whoever trusts the head can
 * check the state and verify the changes that follow, without the changes
 * before it.
 */
export type RollingStart = { change: string; state: unknown[] };
/** Read an untrusted state, strictly: only its canonical encoding passes. */
function stateRecord(value: unknown): RoomState {
  if (!Array.isArray(value) || value.length !== 18)
    throw Error("Invalid room state.");
  const [
    roomId,
    anchor,
    epoch,
    host,
    members,
    arriving,
    paused,
    retainSeats,
    invitation,
    invitationParent,
    reusableInvitation,
    door,
    doorEntrants,
    doorStale,
    retired,
    retiredPins,
    policy,
    invitationGuest,
  ] = value as unknown[];
  const list = (items: unknown): unknown[] => {
    if (!Array.isArray(items)) throw Error("Invalid room state.");
    return items as unknown[];
  };
  const seats = (items: unknown) =>
    list(items).map((seat) => {
      const [identity, fingerprint, name] = list(seat);
      return rollingMember({ identity, fingerprint, name: name || undefined });
    });
  const [, state_, doorEpoch, suite, locatorCommitment, doorKey, by] =
    door === null ? [] : list(door);
  const [, envelope, hop] = list(policy);
  messagePolicyRecord({ envelope, hop });
  const waiting = seats(arriving),
    away = seats(paused);
  const state: RoomState = {
    room: {
      roomId: roomId as string,
      anchor: anchor as string,
      epoch: epoch as number,
      host: host as string,
      members: seats(members),
      ...(waiting.length && { arriving: waiting }),
      ...(away.length && { paused: away }),
      ...(retainSeats === true && { retainSeats: true as const }),
      ...(invitation !== null && {
        invitation: invitation as string,
        invitationParent: invitationParent as string,
        ...(reusableInvitation === true && {
          reusableInvitation: true as const,
        }),
        ...(invitationGuest !== null && {
          invitationGuest: invitationGuest as string,
        }),
      }),
      ...(door !== null && {
        door: doorRecord({
          state: state_,
          epoch: doorEpoch,
          suite,
          ...(state_ === "on" && { locatorCommitment, doorKey, by }),
        }),
        doorEntrants: Object.freeze(list(doorEntrants) as string[]),
      }),
      ...(doorStale === true && { doorStale: true as const }),
    },
    retired: new Set(list(retired) as string[]),
    retiredPins: new Set(list(retiredPins) as string[]),
  };
  // Whatever was read, only the one encoding of it is this state.
  if (JSON.stringify(stateFields(state)) !== JSON.stringify(value))
    throw Error("Invalid room state.");
  return state;
}
/**
 * The verified view at `head`, from the state a proof carries: the state
 * must be the one the head commits to, in the room `anchor` names. The
 * caller trusts `head` (an invitation named it); nothing else is taken on
 * trust.
 */
export async function verifyRollingStart(
  value: unknown,
  anchor: string,
  head: string,
): Promise<RollingView> {
  const { change, state } = exact(value, ["change", "state"]);
  if (!isRollingDigest(change) || !isRollingDigest(head))
    throw Error("Invalid room state.");
  const read = stateRecord(state);
  if (
    read.room.anchor !== anchor ||
    (await rollingHead(change, await stateDigest(read))) !== head
  )
    throw Error("The state is not the one this head commits to.");
  return verified({ ...read.room, head }, read);
}
/**
 * Where a proof that starts at `head` begins in `chain`, and what it
 * carries of that head: the founding record when the head is the anchor,
 * else the head's change digest and state. `chain` is this member's own,
 * which it verified when it received it: its changes are replayed here, not
 * verified again. Undefined when the chain never passed through `head`.
 */
export async function rollingStartAt(
  chain: RollingChain,
  head: string,
): Promise<
  | { index: number; genesis: RollingGenesis; start?: undefined }
  | { index: number; start: RollingStart; genesis?: undefined }
  | undefined
> {
  let view = await verifyRollingGenesis(chain.genesis);
  if (view.head === head) return { index: 0, genesis: chain.genesis };
  for (const [at, { proposal }] of chain.certificates.entries()) {
    view = advance(view, proposal, await rollingProposalId(proposal));
    if (view.head === head)
      return {
        index: at + 1,
        start: {
          change: await rollingChangeId(proposal),
          state: stateFields(stateOf(view)),
        },
      };
  }
  return undefined;
}
export type RollingCertificateVerifier = {
  addVote(raw: unknown): Promise<void>;
  finish(): Promise<{ certificate: RollingCertificate; view: RollingView }>;
};
const verifiedCertificates = new WeakMap<
  RollingCertificate,
  { parent: WeakRef<RollingView>; next: WeakRef<RollingView> }
>();
/** Consume one vote at a time. Space grows only with verified, distinct voters
 * from the already-established roster. No peer-declared total drives allocation. */
export async function beginRollingCertificate(
  view: RollingView,
  proposal: unknown,
  delegation?: unknown,
  signal?: AbortSignal,
): Promise<RollingCertificateVerifier> {
  signal?.throwIfAborted();
  const p = Object.freeze(proposalRecord(proposal));
  if (p.type === "add") Object.freeze(p.grant);
  await checkProposal(view, p);
  const head = await rollingProposalId(p);
  const grant =
    delegation === undefined
      ? undefined
      : await verifyRollingStandby(view, delegation);
  if (
    grant &&
    (p.type !== "handoff" ||
      p.successor !== grant.to ||
      p.retain !== grant.retain ||
      view.host !== grant.from)
  )
    throw Error(
      "The standby delegation only authorizes this pair's exact coordinator handoff.",
    );
  const votes = new Map<string, RollingVote>();
  let checking = false,
    result: { certificate: RollingCertificate; view: RollingView } | undefined;
  return {
    async addVote(raw) {
      signal?.throwIfAborted();
      if (result || checking)
        throw Error("Read membership votes consecutively before finishing.");
      const v = voteRecord(raw);
      checkVote(view, p, head, v);
      if (votes.has(v.voter)) throw Error("A membership vote is duplicated.");
      checking = true;
      try {
        await checkVoteSignature(v);
        signal?.throwIfAborted();
        votes.set(v.voter, Object.freeze(v));
      } finally {
        checking = false;
      }
    },
    async finish() {
      signal?.throwIfAborted();
      if (result) return result;
      if (checking) throw Error("Wait for the pending membership vote.");
      // A departing member's reserved vote counts only on the outgoing side.
      // Candidate acceptance counts only on the incoming side. A pair's host
      // delegation cannot replace the standby's exclusive vote on either side.
      // An arriving seat is on neither side: adding one and retiring one
      // that nobody took leave the voting roster as it was, and a seat
      // proof fills one place on the incoming side.
      const departure =
        (p.type === "handoff" || p.type === "remove") &&
        !arrivingSeat(view, departing(view, p));
      const arrival =
        p.type === "seat" ||
        (p.type === "add" &&
          !!view.paused?.some((m) => m.identity === p.grant.member.identity));
      const departingVoted = departure && votes.has(departing(view, p));
      if (departure && view.retainSeats && !p.retain && !departingVoted)
        throw Error(
          "Permanent departure requires the member’s reserved Leave vote.",
        );
      const outgoing = votes.size + (grant && !votes.has(view.host) ? 1 : 0);
      const incoming =
        votes.size + (arrival ? 1 : 0) - (departingVoted ? 1 : 0);
      if (
        outgoing < rollingMajority(view.members.length) ||
        incoming <
          rollingMajority(
            view.members.length + (arrival ? 1 : departure ? -1 : 0),
          ) ||
        !votes.has(p.type === "handoff" ? p.successor : view.host)
      )
        throw Error(
          "The change lacks the required old and new majorities or their coordinator.",
        );
      const records = [...votes.values()];
      Object.freeze(records);
      const certificate = Object.freeze({
        proposal: p,
        votes: records,
        ...(grant && { delegation: grant }),
      });
      const nextView = advance(view, p, head);
      verifiedCertificates.set(certificate, {
        parent: new WeakRef(view),
        next: new WeakRef(nextView),
      });
      result = Object.freeze({ certificate, view: nextView });
      return result;
    },
  };
}
async function readCertificate(
  view: RollingView,
  value: unknown,
  signal?: AbortSignal,
) {
  const raw = exact(value, ["proposal", "votes", "delegation"]);
  const votes = raw.votes;
  if (
    !Array.isArray(votes) ||
    !votes.length ||
    votes.length > view.members.length
  )
    throw Error("Invalid number of votes for the certified previous roster.");
  const count = votes.length;
  const reader = await beginRollingCertificate(
    view,
    raw.proposal,
    raw.delegation,
    signal,
  );
  for (let i = 0; i < count; i++) await reader.addVote(votes[i]);
  return reader.finish();
}
export async function certifyRollingChange(
  view: RollingView,
  proposal: RollingProposal,
  votes: readonly RollingVote[],
  delegation?: RollingDelegation,
): Promise<RollingCertificate> {
  return (await readCertificate(view, { proposal, votes, delegation }))
    .certificate;
}
export async function applyRollingCertificate(
  view: RollingView,
  certificate: RollingCertificate,
  signal?: AbortSignal,
): Promise<RollingView> {
  signal?.throwIfAborted();
  const cached = verifiedCertificates.get(certificate);
  if (cached?.parent.deref() === view) {
    const checked = cached.next.deref();
    if (checked) return checked;
  }
  return (await readCertificate(view, certificate, signal)).view;
}
/** For a newcomer, pin both the founding digest and the private invitation
 * head. A member can resume a stream from its own already-verified view. */
export async function verifyRollingChain(
  value: unknown,
  anchor?: string,
  expectedHead?: string,
  signal?: AbortSignal,
): Promise<RollingView> {
  if (
    (anchor !== undefined && !isRollingDigest(anchor)) ||
    (expectedHead !== undefined && !isRollingDigest(expectedHead))
  )
    throw Error("Invalid room membership history.");
  signal?.throwIfAborted();
  const { genesis, certificates } = exact(value, ["genesis", "certificates"]);
  if (!Array.isArray(certificates))
    throw Error("Invalid room membership history.");
  const count = certificates.length;
  let view = await verifyRollingGenesis(genesis, anchor);
  for (let i = 0; i < count; i++) {
    signal?.throwIfAborted();
    if (!Object.hasOwn(certificates, i))
      throw Error("Missing membership certificate.");
    view = await applyRollingCertificate(view, certificates[i], signal);
  }
  if (expectedHead !== undefined && view.head !== expectedHead)
    throw Error("The chain does not match the invited epoch.");
  return view;
}

/**
 * Members who may hold the door (spec section 4.2): the member that turned
 * it on, and members that came in through it at this epoch. All of them have
 * contacted the door's operator already. A private member is never eligible.
 * Paused seats stay eligible for when they return.
 */
export function doorHolders(view: RollingView): string[] {
  const door = view.door;
  if (door?.state !== "on") return [];
  const seated = new Set(
    [...view.members, ...(view.paused ?? [])].map((m) => m.identity),
  );
  return [...new Set([door.by!, ...(view.doorEntrants ?? [])])].filter((id) =>
    seated.has(id),
  );
}
