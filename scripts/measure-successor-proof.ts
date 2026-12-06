/**
 * How many certified changes a successor's proof carries through a door.
 *
 * A link names the head at which it was made. When the room's coordinator
 * has changed since, the room proves the successor inside the door session
 * (src/rooms/linkAdmission.ts): the state at the link's head, the changes
 * after it, and members' signatures that the head they reach is current, at
 * most SUCCESSOR_PROOF_BYTES after raw DEFLATE.
 *
 * For each signing suite and room size this builds a room, makes a link,
 * lets the coordinator drop out and return (a handoff that keeps its seat,
 * then its return), and then rotates the invitation until the proof no
 * longer fits. It reports the proof's size after the handoff and the
 * return, the bytes each further change adds, and how many changes after
 * the link's own fit: with the votes a coordinator certifies with (a
 * majority) and half the members' freshness signatures, rounded up, and
 * with every member's vote and signature.
 *
 * Post-quantum members use the test signer (tests/rooms/support): it is not
 * a signature scheme, but its keys and signatures have the suites' real
 * sizes and compress as little as real ones.
 *
 *   bun --no-env-file run scripts/measure-successor-proof.ts
 */
import { wasmBinary } from "../packages/rooms/tests/support/environment";
import {
  generateContactSigningKey,
  generateSessionIdentity,
} from "../packages/session/src/session";
import { nativeContactProvider } from "../packages/rooms/src/signing";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingGenesis,
  createRollingSigner,
  createRollingVoter,
  proveRollingJoin,
  proveRollingSeat,
  rollingHandoff,
  rollingInvitation,
  rollingMajority,
  signRollingStandby,
  verifyRollingChain,
  type RollingChain,
  type RollingMember,
  type RollingProposal,
  type RollingSigner,
  type RollingView,
  type RollingVoter,
} from "../packages/rooms/src/rollingGroupMembership";
import {
  doorQuorum,
  signDoorFreshness,
} from "../packages/rooms/src/doorFreshness";
import {
  packSuccessorProof,
  SUCCESSOR_PROOF_BYTES,
  verifySuccessorProof,
} from "../packages/rooms/src/linkAdmission";

const SUITES = ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s"] as const;
const SIZES = [2, 4, 8, 16];
/** Stop counting here: far more changes than a link outlives. */
const MOST = 600;

type Device = {
  signer: RollingSigner;
  voter: RollingVoter;
  card: RollingMember;
};
const randomHex = (bytes: number) =>
  crypto.getRandomValues(new Uint8Array(bytes)).toHex();

async function device(suite: (typeof SUITES)[number], name: string) {
  const signer =
    suite === "Ed25519"
      ? await createRollingSigner(await generateSessionIdentity({ wasmBinary }))
      : await createRollingSigner({
          contact: await generateContactSigningKey(
            suite,
            await nativeContactProvider(),
          ),
        });
  return {
    signer,
    voter: createRollingVoter(signer),
    card: { identity: signer.identity, fingerprint: randomHex(32), name },
  };
}

async function measure(
  suite: (typeof SUITES)[number],
  size: number,
  everyone: boolean,
) {
  const devices: Device[] = [];
  for (let i = 0; i < size; i++)
    devices.push(await device(suite, "Member " + String(i + 1)));
  const [founder] = devices;
  const chain: RollingChain = await createRollingGenesis(
    randomHex(16),
    founder.card,
    founder.signer,
  );
  let view: RollingView = await verifyRollingChain(chain);
  const seated = () =>
    devices.filter((d) =>
      view.members.some((m) => m.identity === d.card.identity),
    );
  /** Certify with the coordinator's vote first, then others: a majority,
   * or every member. */
  const certify = async (
    p: RollingProposal,
    options?: Parameters<RollingVoter["vote"]>[2],
    delegation?: Awaited<ReturnType<typeof signRollingStandby>>,
  ) => {
    const lead = p.type === "handoff" ? p.successor : view.host;
    const leaving = p.type === "handoff" ? view.host : undefined;
    const voters = seated()
      .filter((d) => d.card.identity !== leaving)
      .sort((a, b) =>
        a.card.identity === lead ? -1 : b.card.identity === lead ? 1 : 0,
      );
    const needed = everyone
      ? voters.length
      : Math.min(voters.length, rollingMajority(view.members.length));
    const votes = [];
    for (const d of voters.slice(0, needed))
      votes.push(await d.voter.vote(view, p, options));
    const certificate = await certifyRollingChange(view, p, votes, delegation);
    chain.certificates.push(certificate);
    view = await applyRollingCertificate(view, certificate);
  };
  // Each newcomer is added, then takes its seat.
  for (const guest of devices.slice(1)) {
    const grant = await authorizeRollingJoin(view, guest.card, founder.signer);
    await certify(await proveRollingJoin(view, grant, guest.signer));
    await certify(await proveRollingSeat(view, guest.signer));
  }
  // The link: its ticket is certified by an invitation change whose parent
  // is the head the link names.
  const known = {
    anchor: view.anchor,
    head: view.head,
    coordinator: view.host,
  };
  await certify(await rollingInvitation(view, randomHex(64), true));
  // The coordinator drops out and its seat is kept; it returns as a member.
  const successor = devices[1];
  await certify(
    await rollingHandoff(view, successor.card.identity, true),
    { hostDisconnected: true },
    size === 2
      ? await signRollingStandby(view, founder.signer, true)
      : undefined,
  );
  if (size > 2) {
    const grant = await authorizeRollingJoin(
      view,
      founder.card,
      successor.signer,
    );
    await certify(await proveRollingJoin(view, grant, founder.signer));
  }
  const proofBytes = async () => {
    const signers = seated();
    const fresh = [];
    for (const d of everyone ? signers : signers.slice(0, doorQuorum(view)))
      fresh.push(await signDoorFreshness(view, d.signer));
    const proof = (await packSuccessorProof(
      chain,
      fresh,
      { head: known.head, stored: false },
      Number.MAX_SAFE_INTEGER,
    ))!;
    return { proof, length: proof.length };
  };
  const first = await proofBytes();
  // The measured proof is one an arrival accepts.
  await verifySuccessorProof(
    first.length <= SUCCESSOR_PROOF_BYTES
      ? first.proof
      : first.proof.subarray(0, 1),
    known,
    {
      head: view.head,
      coordinator: view.members.find((m) => m.identity === view.host)!,
    },
  ).catch((error: unknown) => {
    if (first.length <= SUCCESSOR_PROOF_BYTES) throw error;
  });
  const afterReturn = chain.certificates.length;
  let fits = first.length <= SUCCESSOR_PROOF_BYTES ? afterReturn : 0;
  let last = first.length;
  let perChange: number | undefined;
  while (
    last <= SUCCESSOR_PROOF_BYTES &&
    chain.certificates.length - afterReturn < MOST
  ) {
    await certify(await rollingInvitation(view, randomHex(64), true));
    const next = (await proofBytes()).length;
    perChange ??= next - last;
    last = next;
    if (next <= SUCCESSOR_PROOF_BYTES) fits = chain.certificates.length;
  }
  // Changes after the link's own invitation change.
  // Certificates before it: an add and a seat for each of size - 1 joins.
  const linkChange = 2 * (devices.length - 1) + 1;
  return {
    suite,
    members: size,
    votes: everyone ? "all" : "majority",
    proofAfterHandoffAndReturn: first.length,
    perFurtherChange: perChange ?? null,
    changesAfterTheLinkThatFit: fits ? fits - linkChange : 0,
    capped: chain.certificates.length - afterReturn >= MOST,
  };
}

console.log(
  JSON.stringify({ bun: Bun.version, proofCap: SUCCESSOR_PROOF_BYTES }),
);
for (const suite of SUITES)
  for (const size of SIZES)
    for (const everyone of [false, true])
      console.log(JSON.stringify(await measure(suite, size, everyone)));
