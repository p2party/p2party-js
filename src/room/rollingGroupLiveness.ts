import { hex } from "./volunteerChannels";
import {
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import {
  checkRollingContext,
  localEpochCursor,
  observeRollingView,
  requireRollingMember,
  rollingContext,
  rollingContextFields,
  rollingEpochKeys,
  type RollingEpochContext,
} from "./rollingGroupContext";
import {
  exact,
  validRollingRoomId,
  validRollingTime,
  type RollingView,
} from "./rollingGroupRecords";

export const ROLLING_PROBE_GRACE_MS = 2500;
export const ROLLING_PROBE_TTL_MS = 15000;
export type RollingProbe = RollingEpochContext &
  Readonly<{
    from: string;
    target: string;
    nonce: string;
    issuedAt: number;
    signature: string;
  }>;
type ProbeAnswer<S extends "loss" | "alive"> = RollingEpochContext &
  Readonly<{
    status: S;
    from: string;
    requester: string;
    target: string;
    nonce: string;
    at: number;
    signature: string;
  }>;
export type RollingLoss = ProbeAnswer<"loss">;
export type RollingAlive = ProbeAnswer<"alive">;

// Only locally signed probes enter this table. One outstanding nonce per
// local requester, target and certified epoch. The next observed head releases it.
type LocalProbe = {
  nonce: string;
  issuedAt: number;
  alive: boolean;
  signature?: string;
};
const local = new WeakMap<object, Map<string, LocalProbe>>();
const checked = new WeakSet<RollingProbe>();
function remember(probe: RollingProbe): RollingProbe {
  Object.freeze(probe);
  checked.add(probe);
  return probe;
}
function probeFields(p: Omit<RollingProbe, "signature">) {
  return [...rollingContextFields(p), p.from, p.target, p.nonce, p.issuedAt];
}
function targetFor(view: RollingView, requester: unknown, target: unknown) {
  const from = requireRollingMember(view, requester),
    to = requireRollingMember(view, target);
  if (view.members.length < 4 || to === view.host || to === from)
    throw Error(
      "A liveness probe requires a distinct ordinary member in a group of four or more.",
    );
  return { from, target: to };
}
function fresh(probe: RollingProbe) {
  const age = Date.now() - probe.issuedAt;
  if (age < -ROLLING_PROBE_GRACE_MS || age >= ROLLING_PROBE_TTL_MS)
    throw Error("The group liveness challenge is outside its time window.");
}
function issued(view: RollingView, p: RollingProbe) {
  const cursor = localEpochCursor(p.from, view);
  const current = cursor && local.get(cursor)?.get(p.target);
  return current?.nonce === p.nonce && current.signature === p.signature
    ? current
    : undefined;
}
export async function signRollingProbe(
  view: RollingView,
  signer: RollingSigner,
  target: string,
  nonce = hex(crypto.getRandomValues(new Uint8Array(16))),
): Promise<RollingProbe> {
  const pair = targetFor(view, signer.identity, target);
  if (!validRollingRoomId(nonce)) throw Error("Invalid liveness nonce.");
  observeRollingView(signer, view);
  const cursor = localEpochCursor(signer.identity, view)!;
  let targets = local.get(cursor);
  if (!targets) local.set(cursor, (targets = new Map()));
  const previous = targets.get(target);
  if (previous?.nonce === nonce) throw Error("Use a fresh liveness nonce.");
  // A reused nonce after intervening probes, concurrent signing or a backward
  // clock step must never reproduce the same authorization and reset 'alive'.
  const now = Date.now(),
    issuedAt = Math.max(now, (previous?.issuedAt ?? 0) + 1);
  if (issuedAt - now > ROLLING_PROBE_GRACE_MS)
    throw Error("Wait for the local liveness clock.");
  const slot: LocalProbe = { nonce, issuedAt, alive: false };
  targets.set(target, slot);
  const fields = { ...rollingContext(view), ...pair, nonce, issuedAt };
  const signature = await signer.sign(
    rollingBytes("ordinary-member-probe", probeFields(fields)),
  );
  slot.signature = signature;
  return remember({ ...fields, signature });
}
export async function verifyRollingProbe(
  view: RollingView,
  value: unknown,
): Promise<RollingProbe> {
  const raw = exact(value, [
    ...rollingEpochKeys,
    "from",
    "target",
    "nonce",
    "issuedAt",
    "signature",
  ]);
  const c = checkRollingContext(view, raw);
  if (checked.has(value as RollingProbe)) {
    const p = value as RollingProbe;
    fresh(p);
    return p;
  }
  const { nonce, issuedAt, signature } = raw;
  if (
    !validRollingRoomId(nonce) ||
    !validRollingTime(issuedAt) ||
    !isSignature(signature)
  )
    throw Error("Invalid liveness challenge.");
  const p = {
    ...c,
    ...targetFor(view, raw.from, raw.target),
    nonce,
    issuedAt,
    signature,
  };
  fresh(p);
  await verifyRollingSignature(
    p.from,
    rollingBytes("ordinary-member-probe", probeFields(p)),
    signature,
  );
  return remember(p);
}
function replyFields(p: RollingProbe, from: string, at: number) {
  // The challenge signature authenticates and commits every scope field, the
  // requester, target, nonce and issue time. Replies use distinct purposes.
  return [p.signature, from, at];
}
function responseMember(
  view: RollingView,
  p: RollingProbe,
  from: unknown,
  status: "loss" | "alive",
) {
  const id = requireRollingMember(view, from);
  if (status === "alive" ? id !== p.target : id === p.target || id === p.from)
    throw Error(
      "A liveness response requires the target or an independent witness for that purpose.",
    );
  return id;
}
function responsePurpose(status: "loss" | "alive") {
  return status === "loss"
    ? "observed-ordinary-member-link-loss"
    : "ordinary-member-alive";
}
async function signAnswer<S extends "loss" | "alive">(
  view: RollingView,
  signer: RollingSigner,
  challenge: RollingProbe,
  status: S,
): Promise<ProbeAnswer<S>> {
  const p = await verifyRollingProbe(view, challenge),
    from = responseMember(view, p, signer.identity, status);
  observeRollingView(signer, view);
  const at = Date.now();
  const signature = await signer.sign(
    rollingBytes(responsePurpose(status), replyFields(p, from, at)),
  );
  return Object.freeze({
    ...rollingContext(view),
    status,
    from,
    requester: p.from,
    target: p.target,
    nonce: p.nonce,
    at,
    signature,
  });
}
/** The transport supplies the time of this witness's authenticated direct edge
 * loss and checks for a live replacement before signing. It keeps addresses local. */
export async function signRollingLoss(
  view: RollingView,
  signer: RollingSigner,
  challenge: RollingProbe,
  lostDirectAt: number,
): Promise<RollingLoss> {
  if (
    !validRollingTime(lostDirectAt) ||
    Date.now() - lostDirectAt < ROLLING_PROBE_GRACE_MS
  )
    throw Error(
      "Observe the direct member link loss for the full grace period first.",
    );
  return signAnswer(view, signer, challenge, "loss");
}
export async function signRollingAlive(
  view: RollingView,
  signer: RollingSigner,
  challenge: RollingProbe,
): Promise<RollingAlive> {
  return signAnswer(view, signer, challenge, "alive");
}
async function verifyAnswer<S extends "loss" | "alive">(
  view: RollingView,
  challenge: RollingProbe,
  value: unknown,
  status: S,
): Promise<ProbeAnswer<S>> {
  const p = await verifyRollingProbe(view, challenge);
  const raw = exact(value, [
    ...rollingEpochKeys,
    "status",
    "from",
    "requester",
    "target",
    "nonce",
    "at",
    "signature",
  ]);
  const c = checkRollingContext(view, raw),
    from = responseMember(view, p, raw.from, status);
  const { at, signature } = raw;
  if (
    raw.status !== status ||
    raw.requester !== p.from ||
    raw.target !== p.target ||
    raw.nonce !== p.nonce ||
    !validRollingTime(at) ||
    !isSignature(signature) ||
    at < p.issuedAt - ROLLING_PROBE_GRACE_MS ||
    at >= p.issuedAt + ROLLING_PROBE_TTL_MS ||
    at > Date.now() + ROLLING_PROBE_GRACE_MS
  )
    throw Error("The response does not match the live member challenge.");
  await verifyRollingSignature(
    from,
    rollingBytes(responsePurpose(status), replyFields(p, from, at)),
    signature,
  );
  return Object.freeze({
    ...c,
    status,
    from,
    requester: p.from,
    target: p.target,
    nonce: p.nonce,
    at,
    signature,
  });
}
export async function verifyRollingLoss(
  view: RollingView,
  challenge: RollingProbe,
  value: unknown,
): Promise<RollingLoss> {
  return verifyAnswer(view, challenge, value, "loss");
}
export async function verifyRollingAlive(
  view: RollingView,
  challenge: RollingProbe,
  value: unknown,
): Promise<RollingAlive> {
  const p = await verifyRollingProbe(view, challenge);
  const alive = await verifyAnswer(view, p, value, "alive");
  const slot = issued(view, p);
  if (slot) slot.alive = true;
  return alive;
}
/** A ballot still needs the old and new majorities. Indirect evidence can
 * justify only this local voter's choice about this one ordinary member. */
export async function checkRollingLossEvidence(
  view: RollingView,
  voter: string,
  target: string,
  challenge: RollingProbe,
  evidence: readonly RollingLoss[],
) {
  if (!Array.isArray(evidence) || evidence.length !== 2)
    throw Error("Two independent direct-link witnesses are required.");
  const p = await verifyRollingProbe(view, challenge);
  if (p.from !== voter || p.target !== target || !issued(view, p))
    throw Error("Use the voting member's own current liveness challenge.");
  if (Date.now() - p.issuedAt < ROLLING_PROBE_GRACE_MS)
    throw Error("Wait for the local liveness challenge grace period.");
  const first = await verifyRollingLoss(view, p, evidence[0]);
  const second = await verifyRollingLoss(view, p, evidence[1]);
  if (first.from === second.from)
    throw Error(
      "Two distinct certified witnesses must observe the direct link loss.",
    );
  // A pair of distinct witnesses necessarily includes a member other than the
  // sole host. The requester and target have both been excluded above.
  fresh(p);
  const current = issued(view, p);
  if (!current || current.alive)
    throw Error(
      "The member answered or the local liveness challenge was superseded.",
    );
}

/** A member's signed statement that its own authenticated direct link to
 * `departed` dropped involuntarily at `lostAt`, bound to the current head.
 * The coordinator attaches its own to a pause proposal, so a voter that never
 * had a link to that member can still vote to pause its seat. It never
 * justifies retiring a seat. */
export type RollingDisconnect = RollingEpochContext &
  Readonly<{
    observer: string;
    departed: string;
    lostAt: number;
    signature: string;
  }>;
function disconnectFields(d: Omit<RollingDisconnect, "signature">) {
  return [...rollingContextFields(d), d.observer, d.departed, d.lostAt];
}
function disconnectPair(
  view: RollingView,
  observer: unknown,
  departed: unknown,
) {
  const from = requireRollingMember(view, observer),
    gone = requireRollingMember(view, departed);
  if (from === gone) throw Error("A member cannot observe its own disconnect.");
  return { observer: from, departed: gone };
}
/** The transport supplies the time its own direct edge to the member dropped,
 * after the grace period has passed without a replacement link. */
export async function signRollingDisconnect(
  view: RollingView,
  signer: RollingSigner,
  departed: string,
  lostAt: number,
): Promise<RollingDisconnect> {
  const pair = disconnectPair(view, signer.identity, departed);
  if (
    !validRollingTime(lostAt) ||
    lostAt > Date.now() ||
    Date.now() - lostAt < ROLLING_PROBE_GRACE_MS
  )
    throw Error(
      "Observe the direct link loss for the full grace period first.",
    );
  observeRollingView(signer, view);
  const fields = { ...rollingContext(view), ...pair, lostAt };
  const signature = await signer.sign(
    rollingBytes("observed-member-disconnect", disconnectFields(fields)),
  );
  return Object.freeze({ ...fields, signature });
}
/** Verify an observation for this exact head. A record from another room,
 * epoch or head, about another member, by a non-member or by the departed
 * member itself, dated in the future, or with a bad signature is refused. */
export async function verifyRollingDisconnect(
  view: RollingView,
  value: unknown,
): Promise<RollingDisconnect> {
  const raw = exact(value, [
    ...rollingEpochKeys,
    "observer",
    "departed",
    "lostAt",
    "signature",
  ]);
  const c = checkRollingContext(view, raw),
    pair = disconnectPair(view, raw.observer, raw.departed);
  const { lostAt, signature } = raw;
  if (
    !validRollingTime(lostAt) ||
    !isSignature(signature) ||
    lostAt > Date.now() + ROLLING_PROBE_GRACE_MS
  )
    throw Error("Invalid disconnect observation.");
  const d = { ...c, ...pair, lostAt, signature };
  await verifyRollingSignature(
    d.observer,
    rollingBytes("observed-member-disconnect", disconnectFields(d)),
    signature,
  );
  return Object.freeze(d);
}
