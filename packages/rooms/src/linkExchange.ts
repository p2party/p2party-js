/**
 * The exchange every door runs to open a newcomer's first link.
 *
 * A door is an {@link IntroductionCarrier}: an invitation's store-carried
 * introduction, the typed words-and-PIN door, a link door. Over it the
 * coordinator and the newcomer exchange only the signalling of one WebRTC
 * link, as JSON messages:
 *
 *   coordinator: {invite, proof?}     the offer, sent at once
 *                proof pieces         when the newcomer names an earlier
 *                                     coordinator (binary, see below)
 *   newcomer:    {answer}             its description, sent at once
 *   both:        {ice}                a candidate as it is found; null ends
 *   coordinator: {joined} | {refused} the outcome
 *
 * Who the newcomer is, and whether the room admits it, is decided over that
 * link by the room's one admission (linkAdmission.ts).
 *
 * Before the chain is verified a newcomer reveals its description only to
 * the coordinator it already knows: the one a link names, or the one a
 * returning member stored. A room whose coordinator has changed since must
 * prove the successor inside the door, before the newcomer answers:
 * otherwise the newcomer sends nothing and ends with `LinkTooOld`. A
 * newcomer that typed words knows no coordinator: the door's holder names
 * one in its signed hello (doorAdmission.ts).
 */
import {
  AdmissionEnded,
  DoorCoordinatorUnproven,
  LinkTooOld,
} from "./connectionProblems";
import type { DynamicGroup, DynamicGroupInvite } from "./dynamicGroupTransport";
import {
  verifySuccessorProof,
  type AdmissionDoor,
  type KnownPosition,
} from "./linkAdmission";
import {
  readRollingInvite,
  readRollingReply,
  rollingInviteLink,
  rollingReplyText,
} from "./rollingGroupInvite";
import type { RollingMember, RollingView } from "./rollingGroupRecords";
import { until } from "./volunteerChannels";
import type { OperatorRelay } from "./operatorRelay";

/** One door of a room, as every carrier presents it (spec section 8). */
export interface IntroductionCarrier {
  send(message: Uint8Array): Promise<void>;
  receive(signal: AbortSignal): AsyncIterable<Uint8Array>;
  close(): void;
}
/** Where a link sends its newcomer. */
export type CarrierHint =
  | { via: "stores" }
  | { via: "live" }
  | { via: "door"; origin: string }
  | { via: "node"; card: Uint8Array };

const utf8 = new TextEncoder();
const text = new TextDecoder("utf-8", { fatal: true });
/** A JSON message of the exchange. */
export const exchangeMessage = (value: unknown) =>
  utf8.encode(JSON.stringify(value));
/** Read one: a JSON object, or nothing for a binary message. */
export function readExchangeMessage(
  bytes: Uint8Array,
): Record<string, unknown> {
  if (bytes[0] !== 0x7b) return {};
  const value: unknown = JSON.parse(text.decode(bytes));
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("Invalid door message.");
  return value as Record<string, unknown>;
}

/** The next message of a carrier, or an error once it has none. */
export async function nextMessage(
  carrier: IntroductionCarrier,
  signal: AbortSignal,
): Promise<Uint8Array> {
  for await (const message of carrier.receive(signal)) return message;
  throw Error("The introduction ended.");
}
/** One reader for a whole exchange: every message of a carrier in order,
 * from a single iterator. */
function reader(carrier: IntroductionCarrier, signal: AbortSignal) {
  const inbox = carrier.receive(signal)[Symbol.asyncIterator]();
  return async (): Promise<Uint8Array | undefined> => {
    const read = await inbox.next();
    return read.done ? undefined : read.value;
  };
}

/** A carrier made of two in-memory queues, for tests and local handoffs. */
export function memoryCarriers(): [IntroductionCarrier, IntroductionCarrier] {
  const make = (
    inbox: Uint8Array[],
    wake: { fn?: () => void },
    outbox: Uint8Array[],
    peerWake: { fn?: () => void },
    closed: { value: boolean },
  ): IntroductionCarrier => ({
    send(message) {
      if (closed.value) return Promise.reject(Error("The carrier closed."));
      outbox.push(Uint8Array.from(message));
      peerWake.fn?.();
      return Promise.resolve();
    },
    async *receive(signal) {
      for (;;) {
        while (inbox.length) yield inbox.shift()!;
        if (closed.value) return;
        signal.throwIfAborted();
        await new Promise<void>((resolve, reject) => {
          wake.fn = resolve;
          signal.addEventListener("abort", () => reject(signal.reason), {
            once: true,
          });
        });
      }
    },
    close() {
      closed.value = true;
      wake.fn?.();
      peerWake.fn?.();
    },
  });
  const a: Uint8Array[] = [],
    b: Uint8Array[] = [];
  const wa: { fn?: () => void } = {},
    wb: { fn?: () => void } = {};
  const closed = { value: false };
  return [make(a, wa, b, wb, closed), make(b, wb, a, wa, closed)];
}

// ------------------------------------------------------- proof pieces

/** The first byte of a binary message that carries a piece of a
 * successor's proof: `0x01 ‖ index ‖ bytes`. */
const PROOF_PIECE = 1;
/** Bytes of proof in one piece: it fits one short door record. */
export const PROOF_PIECE_BYTES = 16_000;
/** The most pieces a proof takes. */
const PROOF_PIECES = 16;

function proofPieces(proof: Uint8Array) {
  const pieces: Uint8Array<ArrayBuffer>[] = [];
  for (let at = 0; at < proof.length; at += PROOF_PIECE_BYTES) {
    const part = proof.subarray(at, at + PROOF_PIECE_BYTES);
    const piece = new Uint8Array(2 + part.length);
    piece[0] = PROOF_PIECE;
    piece[1] = pieces.length;
    piece.set(part, 2);
    pieces.push(piece);
  }
  return pieces;
}
/** Collect the pieces an offer announced. A carrier that ends, or sends
 * anything else, before the last one leaves the newcomer without a proof. */
async function readProof(
  next: () => Promise<Uint8Array | undefined>,
  header: unknown,
  signal: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  const pieces = (header as { pieces?: unknown } | undefined)?.pieces;
  if (
    typeof pieces !== "number" ||
    !Number.isSafeInteger(pieces) ||
    pieces < 1 ||
    pieces > PROOF_PIECES
  )
    throw new LinkTooOld();
  const parts: Uint8Array<ArrayBuffer>[] = [];
  try {
    for (;;) {
      const message = await next();
      if (
        message?.[0] !== PROOF_PIECE ||
        message[1] !== parts.length ||
        message.length < 3 ||
        message.length > 2 + PROOF_PIECE_BYTES
      )
        throw Error("Not the next piece of the proof.");
      parts.push(Uint8Array.from(message.subarray(2)));
      if (parts.length === pieces)
        return new Uint8Array(await new Blob(parts).arrayBuffer());
    }
  } catch (cause) {
    signal.throwIfAborted();
    throw new LinkTooOld(cause);
  }
}

// ------------------------------------------------ the shared exchange

/** The part of a room the exchange uses. */
export type AdmittingGroup = Pick<
  DynamicGroup,
  "acceptAnswer" | "cancelInvite" | "trickle"
>;
export type JoiningGroup = Pick<
  DynamicGroup,
  "answerInvite" | "waitForAdmission" | "contact" | "trickle" | "advance"
>;
const RETURN_PREFIX = "p2party-room-return/v1\n";

/** Messages one end reads after the offer and the answer: the other end's
 * candidates and the outcome, with room to spare. What comes after is not
 * read. */
const EXCHANGE_MESSAGES = 128;
/** Send in order, and never fail the caller: a candidate that cannot be
 * sent is one the other end does without. */
function inOrder(carrier: IntroductionCarrier) {
  let last: Promise<unknown> = Promise.resolve();
  return (value: unknown) => {
    last = last
      .then(() => carrier.send(exchangeMessage(value)))
      .catch(() => {});
  };
}

/**
 * The coordinator's side: its offer at once, its candidates as they are
 * found, the newcomer's answer and candidates, and the outcome once the
 * room certified the newcomer.
 */
export async function offerLink(
  carrier: IntroductionCarrier,
  options: {
    group: AdmittingGroup;
    /** Make the invitation: the room's `createInvite`, with `handCarried`
     * false, for this door. */
    invite(): Promise<DynamicGroupInvite>;
    /**
     * Set when the newcomer named a coordinator that is not this one: the
     * successor's proof (linkAdmission.ts packSuccessorProof), or undefined
     * when it cannot be made or is larger than a door carries.
     */
    proof?(): Promise<Uint8Array | undefined>;
    /** Read the newcomer's answer message into its reply text: a door that
     * wants a proof of the link checks it here. */
    verify?(answer: string): Promise<string>;
    /** What the newcomer asked for, when it said: a return, or a join. */
    returning?: boolean;
    /** The seat a return was asked for. */
    seat?: string;
    signal: AbortSignal;
    /** How long the newcomer has to answer the offer. */
    answerMs?: number;
    /** The answer was read and the room starts admitting. */
    onAnswer?(): void;
    /** After the room admitted the newcomer and told it so: the room's own
     * work that follows, which the newcomer does not wait for. A failure
     * here rejects the offer but does not refuse the newcomer. */
    afterAccept?(returning: boolean): Promise<void>;
  },
): Promise<void> {
  const invite = await options.invite();
  const stop = new AbortController();
  const active = AbortSignal.any([options.signal, stop.signal]);
  const say = inOrder(carrier);
  const next = reader(carrier, active);
  let back: boolean;
  try {
    const proof = options.proof && (await options.proof());
    const pieces = proof ? proofPieces(proof) : [];
    await carrier.send(
      exchangeMessage({
        invite: rollingInviteLink(invite),
        // No pieces: there is a successor and no proof of it to carry.
        ...(options.proof && { proof: { pieces: pieces.length } }),
      }),
    );
    for (const piece of pieces) await carrier.send(piece);
    const remote = options.group.trickle(invite.id, (candidate) =>
      say({ ice: candidate }),
    );
    // A holder or newcomer that stalls holds up every other admission:
    // the answer comes within this time or the admission ends.
    const answered = await until(
      next(),
      AbortSignal.any([
        active,
        AbortSignal.timeout(options.answerMs ?? 20_000),
      ]),
    );
    if (!answered) throw Error("The introduction ended.");
    const first = readExchangeMessage(answered);
    if (typeof first.answer !== "string") throw Error("Invalid answer.");
    const reply = options.verify
      ? await options.verify(first.answer)
      : first.answer;
    back = reply.startsWith(RETURN_PREFIX);
    if (options.returning !== undefined && back !== options.returning)
      throw Error("The answer changed its request.");
    const answer = readRollingReply(
      back ? reply.slice(RETURN_PREFIX.length) : reply,
      invite,
    );
    if (options.seat !== undefined && answer.member.identity !== options.seat)
      throw Error("The answer is for another seat.");
    options.onAnswer?.();
    // The newcomer's candidates, while the room admits it.
    void (async () => {
      for (let read = 0; read < EXCHANGE_MESSAGES; read++) {
        const message = await next();
        if (!message) break;
        const { ice } = readExchangeMessage(message);
        if (ice === null || typeof ice === "string") await remote?.(ice);
      }
    })().catch(() => {});
    await options.group.acceptAnswer(answer, answer.member, back);
    // The room certified the newcomer: a carrier that is already gone
    // does not undo that. It is told before the room's own work that
    // follows, which it does not wait for.
    await carrier.send(exchangeMessage({ joined: true })).catch(() => {});
  } catch (error) {
    try {
      options.group.cancelInvite(invite.id);
    } catch {
      /* A signed admission ballot must finish. */
    }
    await carrier
      .send(
        exchangeMessage({ refused: "The room did not admit this arrival." }),
      )
      .catch(() => {});
    throw error;
  } finally {
    stop.abort();
  }
  await options.afterAccept?.(back);
}

/**
 * What a newcomer holds of the room before any link. The anchor: a link
 * with an authority names it, and at the typed door the holder's signed
 * hello does. The room id, the head and the coordinator when a link named
 * them; a returning member's stored view names them too.
 */
export type KnownRoom = {
  /** Absent only for a one-use link that names its coordinator alone. */
  anchor?: string;
  groupId?: string;
  head?: string;
  /** The coordinator's identity. */
  coordinator?: string;
  /** A returning member's stored view. */
  view?: RollingView;
};
const sameCard = (a: RollingMember, b: RollingMember) =>
  a.identity === b.identity && a.fingerprint === b.fingerprint;

/**
 * The newcomer's side: it answers the coordinator it knows, or a successor
 * the room proved inside the door, sends its candidates as they are found
 * and applies the coordinator's. Resolves once the room certified this
 * browser, or, for a returning member, once the coordinator said so.
 */
export async function answerLink(
  carrier: IntroductionCarrier,
  options: {
    group: (invite: DynamicGroupInvite) => Promise<JoiningGroup>;
    room: KnownRoom;
    /** This browser holds a seat in the room. */
    returning?: boolean;
    /** Tell the coordinator this is a return (the default for a returning
     * member); false when the coordinator itself asked this member back. */
    announceReturn?: boolean;
    /** What a completed door session established. */
    door?: AdmissionDoor;
    /** The certified ticket of the link this browser opened. */
    ticket?: { ticket: string; parent: string };
    /** Sign the reply for the coordinator, at a door that wants a proof of
     * the link. */
    prove?(reply: string): Promise<string>;
    /** An operator's relay grant this browser holds for the link. */
    relay?: OperatorRelay;
    signal: AbortSignal;
  },
): Promise<{ group: JoiningGroup; invite: DynamicGroupInvite }> {
  const stop = new AbortController();
  const active = AbortSignal.any([options.signal, stop.signal]);
  const next = reader(carrier, active);
  try {
    return await answer(carrier, options, next, active);
  } finally {
    stop.abort();
  }
}
async function answer(
  carrier: IntroductionCarrier,
  options: Parameters<typeof answerLink>[1],
  next: () => Promise<Uint8Array | undefined>,
  active: AbortSignal,
): Promise<{ group: JoiningGroup; invite: DynamicGroupInvite }> {
  const { room } = options;
  const offered = await next();
  if (!offered) throw Error("The introduction ended.");
  const first = readExchangeMessage(offered);
  if (typeof first.invite !== "string")
    throw Error(
      typeof first.refused === "string"
        ? first.refused
        : "The door sent no invitation.",
    );
  const invite = readRollingInvite(first.invite);
  if (
    (room.anchor !== undefined && invite.anchor !== room.anchor) ||
    (room.groupId !== undefined && invite.groupId !== room.groupId)
  )
    throw new DoorCoordinatorUnproven();
  // Before this browser makes a description: it goes only to the
  // coordinator it knows, or to one the room proves is its successor.
  const stored = room.view?.members.find((m) => m.identity === room.view!.host);
  let proven: Awaited<ReturnType<typeof verifySuccessorProof>> | undefined;
  if (
    room.coordinator !== undefined &&
    invite.coordinator.identity !== room.coordinator
  ) {
    if (room.head === undefined || room.anchor === undefined)
      throw new LinkTooOld();
    const known: KnownPosition = {
      anchor: room.anchor,
      head: room.head,
      coordinator: room.coordinator,
      view: room.view,
    };
    proven = await verifySuccessorProof(
      await readProof(next, first.proof, options.signal),
      known,
      invite,
    );
  } else if (stored && !sameCard(stored, invite.coordinator))
    throw new DoorCoordinatorUnproven();
  const group = await options.group(invite);
  if (proven && room.view) await group.advance(proven.certificates);
  const answered = await group.answerInvite(
    invite,
    invite.coordinator,
    options.ticket,
    options.returning,
    { door: options.door, handCarried: false, relay: options.relay },
  );
  const reply =
    ((options.announceReturn ?? options.returning) ? RETURN_PREFIX : "") +
    rollingReplyText(answered, invite);
  const say = inOrder(carrier);
  say({ answer: options.prove ? await options.prove(reply) : reply });
  const remote = group.trickle(invite.id, (candidate) =>
    say({ ice: candidate }),
  );
  // The coordinator's candidates, then its word on the outcome. A carrier
  // that ends or breaks says nothing: the link decides.
  let refused: Error | undefined;
  const outcome = (async () => {
    try {
      for (let read = 0; read < EXCHANGE_MESSAGES; read++) {
        const message = await next();
        if (!message) break;
        const told = readExchangeMessage(message);
        if (told.ice === null || typeof told.ice === "string")
          await remote?.(told.ice).catch(() => {});
        else if (told.joined === true) return true;
        else if (typeof told.refused === "string") {
          refused = new AdmissionEnded(
            "introduction-ended",
            Error(told.refused),
          );
          break;
        }
      }
    } catch {
      /* The carrier ended. */
    }
    if (refused) throw refused;
    return false;
  })();
  try {
    if (options.returning) {
      if (!(await outcome))
        throw new AdmissionEnded(
          "introduction-ended",
          Error("The carrier ended before the room took this member back."),
        );
    } else {
      const refused = outcome.then(() => new Promise<never>(() => {}));
      const admitted = group.waitForAdmission(invite, active);
      // The wait ends with this exchange, whoever won the race.
      admitted.catch(() => {});
      await Promise.race([admitted, refused]);
      // The coordinator says so too, a moment later; a carrier closed
      // under it would count as a failed admission on its side.
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        outcome.catch(() => {}),
        new Promise((resolve) => (timer = setTimeout(resolve, 3000))),
      ]).finally(() => clearTimeout(timer));
    }
    return { group, invite };
  } catch (error) {
    // When this browser refused the room over its link, that is the reason.
    await group.waitForAdmission(
      invite,
      AbortSignal.abort(error instanceof Error ? error : Error("Refused.")),
    );
    throw error;
  } finally {
    void outcome.catch(() => {});
  }
}
