/**
 * The one admission of a room, as a newcomer checks it over its first link.
 *
 * Whatever door a newcomer came through (an invitation link, the typed
 * words-and-PIN door, a link door), the door only carried the signalling for
 * one WebRTC link to the coordinator. Everything that decides the admission
 * happens over that link, here:
 *
 * - The certified chain arrives in pages and is verified from the room's
 *   anchor (dynamicGroupHistory.ts). A returning member's chain is extended
 *   from the head it stored; anything that forks from it or precedes it is
 *   refused there.
 * - {@link verifyAdmissionHead} then checks the head that chain reached: it is
 *   the invitation's, its coordinator is the authenticated other end of the
 *   link, with the same connection certificate, and the link's invitation
 *   ticket is the certified one.
 * - A newcomer that came through a door also checks the head's door record:
 *   it commits to the locator the newcomer knocked at, under the door key
 *   that signed the holder's hello, at the epoch the grant names; the door is
 *   not stale; and a recent quorum of that head's members signed that it is
 *   current (doorFreshness.ts). A returning member needs no current door:
 *   its seat is its authority.
 *
 * What each check proves: the secret the newcomer holds (words and PIN, or a
 * link's secret) is what it trusts; the chain proves the members descend
 * from the founding record; freshness proves the head is the current one.
 */
import {
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorSquatted,
} from "./connectionProblems";
import {
  doorCurrent,
  verifyDoorFreshness,
  type DoorFreshness,
} from "./doorFreshness";
import {
  exact,
  sameMember,
  type RollingCertificate,
  type RollingChain,
  type RollingGrant,
  type RollingMember,
  type RollingView,
} from "./rollingGroupRecords";
import {
  applyRollingCertificate,
  verifyRollingGenesis,
} from "./rollingGroupMembership";

/** What a completed door session established for an arrival: the commitment
 * of the locator it knocked at and the door key that signed the hello. */
export type AdmissionDoor = { locatorCommitment: string; doorKey: string };

export type AdmissionHead = {
  /** The head of the chain this browser verified from the room's anchor. */
  verified: RollingView;
  /** The room this browser set out to join. */
  roomId: string;
  /** The head the invitation named. */
  head: string;
  /** The authenticated other end of the link. */
  peer: RollingMember;
  /** The certified ticket of the link this browser opened, if it has one. */
  ticket?: { ticket: string; parent: string };
  /** The coordinator's grant for this browser. */
  grant: Pick<RollingGrant, "door">;
  /** Set when this browser came through a door. */
  door?: AdmissionDoor;
  /** This browser returns to a seat it holds. */
  returning: boolean;
  /** Members' freshness signatures, as the coordinator sent them. */
  fresh?: unknown;
  now?: number;
};

/**
 * Check the head a newcomer's chain reached before it signs its admission.
 * Throws `DoorCoordinatorUnproven` when the head is not the invitation's or
 * its coordinator is not the link's other end; for an arrival through a
 * door that is `DoorSquatted`, since the door's holder vouched for that
 * coordinator and head, as it is when the door the arrival knocked at is
 * not the head's. Throws `DoorNotCurrent` when that door is stale or too
 * few members signed that the head is current.
 */
export async function verifyAdmissionHead(a: AdmissionHead): Promise<void> {
  const { verified } = a;
  const coordinator = verified.members.find(
    (m) => m.identity === verified.host,
  );
  if (
    a.head !== verified.head ||
    verified.roomId !== a.roomId ||
    !coordinator ||
    !sameMember(coordinator, a.peer) ||
    (a.ticket &&
      (verified.invitation !== a.ticket.ticket ||
        verified.invitationParent !== a.ticket.parent))
  )
    throw a.door ? new DoorSquatted() : new DoorCoordinatorUnproven();
  if (!a.door) return;
  const record = verified.door;
  if (a.returning) {
    // A seat's return does not depend on the door's words being current,
    // but a head that claims a current door must show it is the room's.
    if (doorCurrent(verified))
      await verifyDoorFreshness(verified, a.fresh, a.now);
    return;
  }
  if (
    record?.state !== "on" ||
    record.locatorCommitment !== a.door.locatorCommitment ||
    record.doorKey !== a.door.doorKey
  )
    throw new DoorSquatted();
  if (a.grant.door !== record.epoch) throw new DoorNotCurrent();
  await verifyDoorFreshness(verified, a.fresh, a.now);
}

// ------------------------------------------------- a successor's proof

/** The most a successor's proof may take, compressed: what one knock can
 * carry to an arrival beside the offer, the candidates and the outcome. */
export const SUCCESSOR_PROOF_BYTES = 160 * 1024;
/** The most a proof may expand to: a bound on what is read, not a format. */
const SUCCESSOR_PLAIN_BYTES = 8 * 1024 * 1024;

/** Read a stream to its end, or fail once it passes `limit` bytes. */
async function drain(stream: ReadableStream<Uint8Array>, limit: number) {
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let total = 0;
  for await (const part of stream as unknown as AsyncIterable<Uint8Array>) {
    total += part.length;
    if (total > limit) throw Error("The proof is larger than a door carries.");
    parts.push(Uint8Array.from(part));
  }
  return new Blob(parts).bytes();
}

/**
 * The proof a coordinator shows a newcomer whose invitation names an
 * earlier coordinator, or a returning member that stored one: the certified
 * changes that made it the coordinator, and members' signatures that its
 * head is current. Raw DEFLATE of the JSON `{genesis?, certificates,
 * fresh}`; undefined when it is larger than a door carries or cannot be
 * made.
 *
 * - For a newcomer the changes run from the founding record: a head is the
 *   digest of the change that made it and does not commit to the member
 *   set, so the changes after the invitation's head cannot be checked
 *   without the ones before it.
 * - For a returning member they run from `from`, the head it stored, which
 *   must be one this chain passed through.
 */
export async function packSuccessorProof(
  chain: RollingChain,
  fresh: readonly DoorFreshness[] | undefined,
  from?: string,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  if (!fresh?.length) return undefined;
  let proof: Record<string, unknown>;
  if (from === undefined)
    proof = { genesis: chain.genesis, certificates: chain.certificates, fresh };
  else {
    const start = chain.certificates.findIndex(
      (certificate) => certificate.proposal.parent === from,
    );
    if (start < 0) return undefined;
    proof = { certificates: chain.certificates.slice(start), fresh };
  }
  try {
    return await drain(
      new Blob([JSON.stringify(proof)])
        .stream()
        .pipeThrough(new CompressionStream("deflate-raw")),
      SUCCESSOR_PROOF_BYTES,
    );
  } catch {
    return undefined;
  }
}

/** What an arrival held of the room before the door: a link's anchor, head
 * and coordinator, or, for a returning member, the view it stored. */
export type KnownPosition = {
  anchor: string;
  head: string;
  coordinator: string;
  view?: RollingView;
};

/**
 * An arrival's check, inside the door session and before it makes a
 * description: the changes verify from what it holds (the founding record
 * under its anchor, or its stored view) to the head it is offered; the
 * position its invitation names is one the chain passed through, with the
 * coordinator it names; the coordinator certified at the offered head is
 * the one that offers; and a recent quorum of that head's members signed
 * that it is the room's current head, so a removed coordinator cannot show
 * the prefix in which it was elected.
 *
 * The coordinator is followed through the verified view after every
 * change, whatever kind of change moved it.
 */
export async function verifySuccessorProof(
  proof: Uint8Array,
  known: KnownPosition,
  offered: { head: string; coordinator: RollingMember },
  now?: number,
): Promise<{ view: RollingView; certificates: RollingCertificate[] }> {
  try {
    if (proof.length > SUCCESSOR_PROOF_BYTES)
      throw Error("The proof is larger than a door carries.");
    const { genesis, certificates, fresh } = exact(
      JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(
          await drain(
            new Blob([Uint8Array.from(proof)])
              .stream()
              .pipeThrough(new DecompressionStream("deflate-raw")),
            SUCCESSOR_PLAIN_BYTES,
          ),
        ),
      ),
      ["genesis", "certificates", "fresh"],
    );
    if (!Array.isArray(certificates))
      throw Error("Invalid room membership history.");
    let view: RollingView;
    if (known.view) {
      if (
        genesis !== undefined ||
        known.view.anchor !== known.anchor ||
        known.view.head !== known.head ||
        known.view.host !== known.coordinator
      )
        throw Error("The proof does not start at this member's head.");
      view = known.view;
    } else view = await verifyRollingGenesis(genesis, known.anchor);
    const at = (v: RollingView) =>
      v.head === known.head && v.host === known.coordinator;
    let onChain = at(view);
    const applied: RollingCertificate[] = [];
    for (const certificate of certificates as RollingCertificate[]) {
      view = await applyRollingCertificate(view, certificate);
      applied.push(certificate);
      onChain ||= at(view);
    }
    if (!onChain) throw Error("The invitation is not from this room's chain.");
    const coordinator = view.members.find((m) => m.identity === view.host);
    if (
      view.head !== offered.head ||
      !coordinator ||
      !sameMember(coordinator, offered.coordinator)
    )
      throw Error("The chain certifies another coordinator.");
    await verifyDoorFreshness(view, fresh, now);
    return { view, certificates: applied };
  } catch (cause) {
    throw new DoorCoordinatorUnproven(cause);
  }
}
