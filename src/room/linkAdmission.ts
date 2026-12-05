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
import { doorCurrent, verifyDoorFreshness } from "./doorFreshness";
import {
  sameMember,
  type RollingGrant,
  type RollingMember,
  type RollingView,
} from "./rollingGroupRecords";
import {
  verifyRollingChain,
  type RollingChain,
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
 * its coordinator is not the link's other end, `DoorSquatted` when the door
 * the newcomer knocked at is not the head's, and `DoorNotCurrent` when that
 * door is stale or too few members signed that the head is current.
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
    throw new DoorCoordinatorUnproven();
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

/** The most a successor's proof may take in a door session, compressed. */
export const SUCCESSOR_PROOF_BYTES = 96 * 1024;
/** The most a proof may expand to: a bound on what is read, not a format. */
const SUCCESSOR_PLAIN_BYTES = 4 * 1024 * 1024;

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
 * The certified chain as one door field: raw DEFLATE of its JSON, or
 * undefined when it would not fit a door session. A newcomer whose
 * invitation names a coordinator that has since been replaced is shown this
 * before it answers, so that it reveals its connection description only to
 * a coordinator the chain certifies.
 *
 * The proof runs from the founding record, not from the invitation's head:
 * a head is the digest of the change that made it and does not commit to the
 * member set, so the changes after it cannot be checked without the ones
 * before it.
 */
export async function packSuccessorProof(
  chain: unknown,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  try {
    return await drain(
      new Blob([JSON.stringify(chain)])
        .stream()
        .pipeThrough(new CompressionStream("deflate-raw")),
      SUCCESSOR_PROOF_BYTES,
    );
  } catch {
    return undefined;
  }
}

/**
 * A newcomer's check, inside the door session and before it answers: the
 * chain verifies from the anchor its invitation names to the head it is
 * offered, the invitation's own head and coordinator are on that chain, and
 * the coordinator certified at the offered head is the one that offers.
 */
export async function verifySuccessorProof(
  proof: Uint8Array,
  known: { anchor: string; head: string; coordinator: string },
  offered: { head: string; coordinator: RollingMember },
): Promise<RollingView> {
  try {
    if (proof.length > SUCCESSOR_PROOF_BYTES)
      throw Error("The proof is larger than a door carries.");
    const chain: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(
        await drain(
          new Blob([Uint8Array.from(proof)])
            .stream()
            .pipeThrough(new DecompressionStream("deflate-raw")),
          SUCCESSOR_PLAIN_BYTES,
        ),
      ),
    );
    const view = await verifyRollingChain(chain, known.anchor, offered.head);
    const coordinator = view.members.find((m) => m.identity === view.host);
    if (!coordinator || !sameMember(coordinator, offered.coordinator))
      throw Error("The chain certifies another coordinator.");
    // The invitation's own position lies on this chain: the head it names
    // is one the chain passed through, coordinated there by the member it
    // names. Only a handoff changes the coordinator.
    const { genesis, certificates } = chain as RollingChain;
    let host = genesis.founder.identity,
      onChain = false;
    for (const { proposal } of certificates) {
      onChain ||= proposal.parent === known.head && host === known.coordinator;
      if (proposal.type === "handoff") host = proposal.successor;
    }
    onChain ||= view.head === known.head && host === known.coordinator;
    if (!onChain) throw Error("The invitation is not from this room's chain.");
    return view;
  } catch (cause) {
    throw new DoorCoordinatorUnproven(cause);
  }
}
