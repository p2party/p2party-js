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
 * - A link's door (linkDoor.ts) is derived from the link's secret and no
 *   head records it. What ties it to the head is the link's ticket, which
 *   the head certifies; the same quorum shows that the head is current.
 * - A browser the room had already added, and that lost sight of it, is
 *   granted nothing: the head must hold its seat, taken or not.
 *
 * What each check proves: the secret the newcomer holds (words and PIN, or a
 * link's secret) is what it trusts; the chain proves the members descend
 * from the founding record; freshness proves the head is the current one.
 */
import {
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorSquatted,
  LinkTooOld,
} from "./connectionProblems";
import {
  doorCurrent,
  verifyDoorFreshness,
  verifyHeadFreshness,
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
  rollingStartAt,
  verifyRollingGenesis,
  verifyRollingStart,
} from "./rollingGroupMembership";

/** What a completed door session established for an arrival: the commitment
 * of the locator it knocked at and the door key that signed the hello. */
export type AdmissionDoor =
  | { locatorCommitment: string; doorKey: string }
  /** The door of the link this browser opened: see linkDoor.ts. */
  | { link: true };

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
  /** The coordinator's grant for this browser. None when the room had
   * already added it: then `seat` is the card the head must hold. */
  grant?: Pick<RollingGrant, "door">;
  seat?: RollingMember;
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
 * few members signed that the head is current, and `LinkTooOld` when the
 * head no longer certifies the link whose door the arrival came through.
 */
export async function verifyAdmissionHead(a: AdmissionHead): Promise<void> {
  const { verified } = a;
  const coordinator = verified.members.find(
    (m) => m.identity === verified.host,
  );
  const link = !!a.door && "link" in a.door;
  const ticketed =
    !a.ticket ||
    (verified.invitation === a.ticket.ticket &&
      verified.invitationParent === a.ticket.parent);
  if (
    a.head !== verified.head ||
    verified.roomId !== a.roomId ||
    !coordinator ||
    !sameMember(coordinator, a.peer) ||
    (!ticketed && !link)
  )
    throw a.door ? new DoorSquatted() : new DoorCoordinatorUnproven();
  if (
    !a.grant &&
    ![...verified.members, ...(verified.arriving ?? [])].some(
      (m) => !!a.seat && sameMember(m, a.seat),
    )
  )
    throw new DoorCoordinatorUnproven(
      Error("The room holds no seat for this identity."),
    );
  if (!a.door) return;
  if ("link" in a.door) {
    // Whoever holds the link can hold its door, so the door proves nothing
    // of the room. The head does: it descends from the link's anchor, it
    // certifies the link's ticket, and its members say it is current.
    if (!a.ticket || !ticketed) throw new LinkTooOld();
    if (a.grant?.door !== undefined) throw new DoorNotCurrent();
    await verifyHeadFreshness(verified, a.fresh, a.now);
    return;
  }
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
  if (a.grant && a.grant.door !== record.epoch) throw new DoorNotCurrent();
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
  return new Uint8Array(await new Blob(parts).arrayBuffer());
}

/**
 * The proof a coordinator shows an arrival that names an earlier
 * coordinator: the certified changes since the head the arrival holds, and
 * members' signatures that the head they reach is current. Raw DEFLATE of
 * the JSON `{genesis? | start?, certificates, fresh}`; undefined when it is
 * larger than a door carries, when nobody signed the head recently, or when
 * this chain never passed through `known.head`.
 *
 * - A link names a head. Every head commits to the room's state there
 *   (rollingGroupMembership.ts, `rollingStartAt`), so the proof starts at
 *   that head: it carries the state, which must hash to what the head
 *   commits to, and only the changes after it. A link made at the founding
 *   record gets that record instead.
 * - A returning member (`stored`) holds the verified view at its head: its
 *   proof carries the changes alone.
 * - `fresh` is newest first. All of it travels when it fits; otherwise only
 *   the first `quorum` signatures, the fewest an arrival accepts.
 */
export async function packSuccessorProof(
  chain: RollingChain,
  fresh: readonly DoorFreshness[] | undefined,
  known: { head: string; stored: boolean; quorum?: number },
  /** For measurements: how large a proof may be. */
  limit = SUCCESSOR_PROOF_BYTES,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  if (!fresh?.length) return undefined;
  const from = await rollingStartAt(chain, known.head);
  if (!from) return undefined;
  const { index, ...start } = from;
  const pack = async (signatures: readonly DoorFreshness[]) => {
    try {
      return await drain(
        new Blob([
          JSON.stringify({
            ...(!known.stored && start),
            certificates: chain.certificates.slice(index),
            fresh: signatures,
          }),
        ])
          .stream()
          .pipeThrough(new CompressionStream("deflate-raw")),
        limit,
      );
    } catch {
      return undefined;
    }
  };
  const { quorum = fresh.length } = known;
  return (
    (await pack(fresh)) ??
    (quorum < fresh.length ? pack(fresh.slice(0, quorum)) : undefined)
  );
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
 * description. The proof starts at the head the arrival holds: its stored
 * view, or the state that head commits to (the founding record, for a head
 * that is the anchor), with the coordinator it names. The changes verify
 * from there to the head it is offered, none skipped; the coordinator
 * certified at the offered head is the one that offers; and a recent quorum
 * of that head's members signed that it is the room's current head, so a
 * removed coordinator cannot show the changes that once elected it.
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
    const { genesis, start, certificates, fresh } = exact(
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
      ["genesis", "start", "certificates", "fresh"],
    );
    if (
      !Array.isArray(certificates) ||
      (known.view ? 0 : 1) !==
        (genesis === undefined ? 0 : 1) + (start === undefined ? 0 : 1)
    )
      throw Error("Invalid room membership history.");
    let view =
      known.view ??
      (start === undefined
        ? await verifyRollingGenesis(genesis, known.anchor)
        : await verifyRollingStart(start, known.anchor, known.head));
    if (
      view.anchor !== known.anchor ||
      view.head !== known.head ||
      view.host !== known.coordinator
    )
      throw Error("The proof does not start at the head this arrival holds.");
    const applied: RollingCertificate[] = [];
    for (const certificate of certificates as RollingCertificate[]) {
      view = await applyRollingCertificate(view, certificate);
      applied.push(certificate);
    }
    const coordinator = view.members.find((m) => m.identity === view.host);
    if (
      view.head !== offered.head ||
      !coordinator ||
      !sameMember(coordinator, offered.coordinator)
    )
      throw Error("The chain certifies another coordinator.");
    await verifyHeadFreshness(view, fresh, now);
    return { view, certificates: applied };
  } catch (cause) {
    throw new DoorCoordinatorUnproven(cause);
  }
}
