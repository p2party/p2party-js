/**
 * A door as an introduction carrier (spec sections 3 and 8).
 *
 * A door only carries: it proves that both ends know a secret, hands a
 * typed-PIN arrival the room's invitation, and takes the signalling of one
 * WebRTC link between the arrival and the coordinator across an
 * {@link IntroductionCarrier}. The room's admission runs over that link
 * (linkAdmission.ts), as it does for an invitation link.
 *
 * At the words-and-PIN door the carrier is the PIN session between the
 * arrival and the member holding the door; when that holder is not the
 * coordinator, it forwards the exchange in-band over its own link to the
 * coordinator (`door-admit`, `door-reply` and `door-cancel` records).
 *
 * The coordinator's first message carries a one-time admission prekey in the
 * envelope advertisement format (X25519, ML-KEM-1024 and HQC-5). The arrival
 * seals its answer, which holds its WebRTC description, to that prekey with
 * `from = SHA-512(knockId)`: the holder relays it but cannot read it (R2).
 */
import type { ServerDescriptor } from "../session";
import type { DynamicGroup, DynamicGroupInvite } from "./dynamicGroupTransport";
import type { GroupEnvelopeModule } from "./groupEnvelopeApi";
import { memberDigest } from "./groupEnvelopeSession";
import { groupPolicyDigest } from "./groupMessagePolicy";
import {
  readRollingInvite,
  readRollingReply,
  rollingInviteLink,
  rollingReplyText,
} from "./rollingGroupInvite";
import {
  isGroupIdentity,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import { doorRecord, type DoorRecord } from "./rollingGroupMembership";
import {
  DoorKnockEnded,
  DoorSignaling,
  fromBase64Url,
  signDoor,
  BASE64URL,
  verifyDoor,
  type DoorKnock,
  type DoorSigningKey,
} from "./doorSignaling";
import {
  DoorBudgetExceeded,
  DoorHandshakeFailed,
  DoorRefusals,
  holdDoorSession,
  openDoorSession,
  type DoorChannel,
} from "./doorSession";
import { roomWasmBinary } from "./services";
import {
  DoorAbsent,
  DoorCoordinatorUnproven,
  DoorPinRefused,
  DoorSquatted,
} from "./connectionProblems";
import {
  packSuccessorProof,
  verifySuccessorProof,
  type AdmissionDoor,
} from "./linkAdmission";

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

/** A signal-role entry of the signed directory, as pickForRoom ranks it. */
export type DoorInstance = {
  origin: string;
  operator: Pick<ServerDescriptor["operator"], "key">;
  roles: Pick<ServerDescriptor["roles"], "signal" | "lookup" | "relay">;
};

/** What an arrival asks of the room behind a door. `knows`: the coordinator
 * its invitation names, when a link gave it one; a room whose coordinator
 * has changed since answers with the proof of its successor. */
export type DoorRequest =
  | { t: "request"; kind: "join"; knows?: string }
  | { t: "request"; kind: "return"; seat: string };
/** Read an untrusted door request, strictly. */
export function doorRequest(value: unknown): DoorRequest {
  const r = value as Partial<DoorRequest> & { knows?: unknown; seat?: unknown };
  if (r?.t === "request" && r.kind === "return" && isGroupIdentity(r.seat))
    return { t: "request", kind: "return", seat: r.seat };
  if (
    r?.t === "request" &&
    r.kind === "join" &&
    (r.knows === undefined || isGroupIdentity(r.knows))
  )
    return {
      t: "request",
      kind: "join",
      ...(r.knows !== undefined && { knows: r.knows }),
    };
  throw Error("Invalid door request.");
}

const utf8 = new TextEncoder();
const text = new TextDecoder("utf-8", { fatal: true });
const json = (value: unknown) => utf8.encode(JSON.stringify(value));
const parse = (bytes: Uint8Array): Record<string, unknown> => {
  const value: unknown = JSON.parse(text.decode(bytes));
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("Invalid door message.");
  return value as Record<string, unknown>;
};
const sha512 = async (bytes: Uint8Array) =>
  new Uint8Array(await crypto.subtle.digest("SHA-512", Uint8Array.from(bytes)));

/** The next message of a carrier, or an error once it has none. */
export async function nextMessage(
  carrier: IntroductionCarrier,
  signal: AbortSignal,
): Promise<Uint8Array> {
  for await (const message of carrier.receive(signal)) return message;
  throw Error("The introduction ended.");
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

/** A carried message as a door record field: a JSON object as itself
 * (`m`), anything else as base64url (`d`). */
export function carryFields(message: Uint8Array): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(text.decode(message));
    if (value && typeof value === "object" && !Array.isArray(value))
      return { m: value };
  } catch {
    /* Not JSON: carried as bytes. */
  }
  return { d: message.toBase64(BASE64URL) };
}
/** The carried message of a door record, if it has one. */
export function carried(record: Record<string, unknown>) {
  if (record.m && typeof record.m === "object" && !Array.isArray(record.m))
    return json(record.m);
  if (typeof record.d === "string") return fromBase64Url(record.d);
  return undefined;
}
/** The door session as a carrier: each message is one `carry` record. A
 * message that arrived inside the holder's hello comes first. */
export function channelCarrier(
  channel: DoorChannel,
  first?: Uint8Array,
): IntroductionCarrier {
  let waiting = first;
  return {
    send: (message) => channel.send({ t: "carry", ...carryFields(message) }),
    async *receive(signal) {
      if (waiting) {
        const message = waiting;
        waiting = undefined;
        yield message;
      }
      for (;;) {
        signal.throwIfAborted();
        const message = await channel.receive();
        const bytes = message.t === "carry" ? carried(message) : undefined;
        if (bytes) {
          yield bytes;
          continue;
        }
        if (message.t === "refuse")
          throw Error("The room did not admit this arrival.");
        throw Error("Unexpected door message.");
      }
    },
    close: () => void channel.destroy().catch(() => {}),
  };
}

// --------------------------------------------------------------- hello

/** What a holder's hello signs with the door key: this session's binding
 * and the room and door it presents. A browser that knows the door's words
 * but not its certified key cannot make one, so it cannot sit between an
 * arrival and the room's own door. */
const helloBytes = (
  binding: Uint8Array<ArrayBuffer>,
  anchor: string,
  door: DoorRecord,
) =>
  new Blob([
    binding,
    json([
      "p2party/door-hello/v3",
      anchor,
      door.epoch,
      door.locatorCommitment,
      door.doorKey,
      door.by,
    ]),
  ]).bytes();
export async function signHello(
  channel: DoorChannel,
  anchor: string,
  door: DoorRecord,
  doorKey: DoorSigningKey,
) {
  return {
    t: "hello",
    anchor,
    door,
    sig: (
      await signDoor(doorKey, await helloBytes(channel.binding, anchor, door))
    ).toBase64(BASE64URL),
  };
}
/**
 * Check a holder's hello against the locator this arrival knocked at: signed
 * with the door key of a door record that commits to it, inside this
 * completed session. The hello only says which room and door the holder
 * presents; that the room certifies this door record is checked against the
 * chain, over the arrival's first link (linkAdmission.ts).
 */
export async function readHello(
  channel: DoorChannel,
  message: Record<string, unknown>,
  locatorCommitment: string,
): Promise<{ anchor: string; door: DoorRecord }> {
  if (
    message.t !== "hello" ||
    typeof message.anchor !== "string" ||
    !/^[0-9a-f]{128}$/u.test(message.anchor) ||
    typeof message.sig !== "string"
  )
    throw Error("The door did not introduce its room.");
  const door = doorRecord(message.door);
  if (
    door.state !== "on" ||
    door.locatorCommitment !== locatorCommitment ||
    !(await verifyDoor(
      door.doorKey!,
      await helloBytes(channel.binding, message.anchor, door),
      fromBase64Url(message.sig),
    ))
  )
    throw new DoorSquatted();
  return { anchor: message.anchor, door };
}

// --------------------------------------------------- admission prekey

const knockDigest = (knockId: string) => sha512(fromBase64Url(knockId));

/** The coordinator's one-time admission prekey for one knock. */
export type AdmissionPrekey = {
  advert: Uint8Array;
  open(
    envelope: string,
    capsule: Uint8Array,
    body: Uint8Array,
  ): Promise<Uint8Array>;
  destroy(): void;
};
export async function admissionPrekey(
  module: GroupEnvelopeModule,
  options: {
    anchor: string;
    coordinator: string;
    signer: RollingSigner;
    knockId: string;
    wasmBinary?: ArrayBuffer | Uint8Array;
  },
): Promise<AdmissionPrekey> {
  const [self, from, policyDigest] = await Promise.all([
    memberDigest(options.anchor, options.coordinator),
    knockDigest(options.knockId),
    groupPolicyDigest(),
  ]);
  const envelopes = await module.createGroupEnvelopes(
    {
      groupAnchor: Uint8Array.fromHex(options.anchor),
      policyDigest,
      self: self.bytes,
      sign: async (message) =>
        Uint8Array.fromHex(await options.signer.sign(message)),
    },
    options.wasmBinary && { wasmBinary: options.wasmBinary },
  );
  try {
    const advert = await envelopes.advertise(from, 1);
    if (!advert) throw Error("No admission prekey was made.");
    return {
      advert,
      async open(envelope, capsule, body) {
        const key = await envelopes.openKey(
          from,
          Uint8Array.fromHex(envelope),
          capsule,
        );
        try {
          return await key.open(0, body);
        } finally {
          key.wipe();
        }
      },
      destroy: () => envelopes.destroy(),
    };
  } catch (error) {
    envelopes.destroy();
    throw error;
  }
}
/** The arrival's answer, sealed to the coordinator's admission prekey. */
export async function sealAdmission(
  module: GroupEnvelopeModule,
  options: {
    anchor: string;
    coordinator: string;
    knockId: string;
    advert: Uint8Array;
    answer: Uint8Array;
    wasmBinary?: ArrayBuffer | Uint8Array;
  },
): Promise<{ envelope: string; capsule: Uint8Array; body: Uint8Array }> {
  const [self, coordinator, policyDigest] = await Promise.all([
    knockDigest(options.knockId),
    memberDigest(options.anchor, options.coordinator),
    groupPolicyDigest(),
  ]);
  const envelopes = await module.createGroupEnvelopes(
    {
      groupAnchor: Uint8Array.fromHex(options.anchor),
      policyDigest,
      self,
      sign: () => Promise.reject(Error("An arrival advertises no prekeys.")),
    },
    options.wasmBinary && { wasmBinary: options.wasmBinary },
  );
  try {
    await envelopes.acceptAdvert(
      coordinator.bytes,
      options.advert,
      async (message, signature) => {
        try {
          await verifyRollingSignature(
            options.coordinator,
            Uint8Array.from(message),
            signature.toHex(),
          );
          return true;
        } catch {
          return false;
        }
      },
    );
    const id = crypto.getRandomValues(new Uint8Array(64));
    const { key, capsules } = await envelopes.sealKey(
      id,
      [coordinator.bytes],
      AbortSignal.timeout(15_000),
    );
    try {
      const capsule = capsules.get(coordinator.hex);
      if (!capsule) throw Error("The admission capsule is missing.");
      return {
        envelope: id.toHex(),
        capsule,
        body: await key.seal(0, options.answer),
      };
    } finally {
      key.wipe();
    }
  } finally {
    envelopes.destroy();
  }
}

// ------------------------------------------------ the shared exchange

/** The part of a room the exchange uses. */
export type AdmittingGroup = Pick<
  DynamicGroup,
  "createInvite" | "acceptAnswer" | "cancelInvite" | "checkpoint"
>;
export type JoiningGroup = Pick<
  DynamicGroup,
  "answerInvite" | "waitForAdmission" | "contact"
>;
const RETURN_PREFIX = "p2party-room-return/v1\n";

/**
 * The coordinator's side of a door session. The door is only a carrier: it
 * takes the coordinator's offer of one WebRTC link to the arrival, with a
 * one-time prekey, and brings back the arrival's answer sealed to that
 * prekey. Who the arrival is, and whether the room admits it, is decided
 * over that link by the room's one admission (linkAdmission.ts).
 */
export async function admitThroughCarrier(
  carrier: IntroductionCarrier,
  request: DoorRequest,
  options: {
    group: AdmittingGroup;
    module: GroupEnvelopeModule;
    anchor: string;
    coordinator: string;
    signer: RollingSigner;
    knockId: string;
    /** The door epoch the grant names. */
    door: number;
    wasmBinary?: ArrayBuffer | Uint8Array;
    signal: AbortSignal;
    /** How long the newcomer has to answer the invitation. */
    answerMs?: number;
  },
): Promise<void> {
  const returning = request.kind === "return";
  const invite = await options.group.createInvite(
    undefined,
    undefined,
    false,
    returning ? "door" : undefined,
    { door: options.door },
  );
  let prekey: AdmissionPrekey | undefined;
  try {
    // An arrival whose invitation names an earlier coordinator is shown,
    // before it answers, the chain that certifies this one, when it fits.
    const successor =
      request.kind === "join" &&
      request.knows !== undefined &&
      request.knows !== options.coordinator;
    const [made, proof] = await Promise.all([
      admissionPrekey(options.module, options),
      successor
        ? packSuccessorProof(options.group.checkpoint()?.chain)
        : undefined,
    ]);
    prekey = made;
    await carrier.send(
      json({
        invite: rollingInviteLink(invite),
        prekey: prekey.advert.toBase64(BASE64URL),
        ...(proof && { proof: proof.toBase64(BASE64URL) }),
      }),
    );
    // A holder or newcomer that stalls holds up every other admission:
    // the sealed answer comes within this time or the admission ends.
    const sealed = parse(
      await nextMessage(
        carrier,
        AbortSignal.any([
          options.signal,
          AbortSignal.timeout(options.answerMs ?? 20_000),
        ]),
      ),
    );
    if (
      typeof sealed.envelope !== "string" ||
      typeof sealed.capsule !== "string" ||
      typeof sealed.body !== "string"
    )
      throw Error("Invalid sealed answer.");
    const reply = text.decode(
      await prekey.open(
        sealed.envelope,
        fromBase64Url(sealed.capsule),
        fromBase64Url(sealed.body),
      ),
    );
    const back = reply.startsWith(RETURN_PREFIX);
    if (back !== returning) throw Error("The answer changed its request.");
    const answer = readRollingReply(
      back ? reply.slice(RETURN_PREFIX.length) : reply,
      invite,
    );
    if (returning && answer.member.identity !== request.seat)
      throw Error("The answer is for another seat.");
    await options.group.acceptAnswer(answer, answer.member, back);
    await carrier.send(json({ joined: true }));
  } catch (error) {
    try {
      options.group.cancelInvite(invite.id);
    } catch {
      /* A signed admission ballot must finish. */
    }
    await carrier
      .send(json({ refused: "The room did not admit this arrival." }))
      .catch(() => {});
    throw error;
  } finally {
    prekey?.destroy();
  }
}

/**
 * What an arrival holds of the room before any link: its anchor always (a
 * link names it; at the typed door the holder's hello does, inside the
 * completed session), and the room id, the head and the coordinator when a
 * link named them.
 */
export type KnownRoom = {
  anchor: string;
  groupId?: string;
  head?: string;
  coordinator?: string;
};

/**
 * The newcomer's side. It answers the coordinator its invitation names; a
 * successor is answered once the chain it sent with its offer certifies it,
 * or, when that chain did not fit the door session, unproven (`onUnproven`)
 * and checked over the link like everything else. Resolves once the room
 * certified this browser.
 */
export async function joinThroughCarrier(
  carrier: IntroductionCarrier,
  options: {
    group: (invite: DynamicGroupInvite) => Promise<JoiningGroup>;
    module: GroupEnvelopeModule;
    room: KnownRoom;
    knockId: string;
    returning?: boolean;
    /** What the completed door session established. */
    door: AdmissionDoor;
    /** The certified ticket of the link this browser opened. */
    ticket?: { ticket: string; parent: string };
    wasmBinary?: ArrayBuffer | Uint8Array;
    signal: AbortSignal;
    /** The offering coordinator is not the invitation's and sent no proof. */
    onUnproven?(): void;
  },
): Promise<{ group: JoiningGroup; invite: DynamicGroupInvite }> {
  const { room } = options;
  const first = parse(await nextMessage(carrier, options.signal));
  if (typeof first.invite !== "string" || typeof first.prekey !== "string") {
    throw Error(
      typeof first.refused === "string"
        ? first.refused
        : "The door sent no invitation.",
    );
  }
  const invite = readRollingInvite(first.invite);
  if (
    invite.anchor !== room.anchor ||
    (room.groupId !== undefined && invite.groupId !== room.groupId)
  )
    throw new DoorCoordinatorUnproven();
  // Before this browser makes a description: it goes only to the coordinator
  // its invitation names, or to one the chain certifies as its successor.
  if (
    room.coordinator !== undefined &&
    invite.coordinator.identity !== room.coordinator
  ) {
    if (typeof first.proof === "string" && room.head !== undefined)
      await verifySuccessorProof(
        fromBase64Url(first.proof),
        { anchor: room.anchor, head: room.head, coordinator: room.coordinator },
        invite,
      );
    else options.onUnproven?.();
  }
  const group = await options.group(invite);
  const answer = await group.answerInvite(
    invite,
    invite.coordinator,
    options.ticket,
    options.returning,
    options.door,
  );
  const reply =
    (options.returning ? RETURN_PREFIX : "") + rollingReplyText(answer, invite);
  const sealed = await sealAdmission(options.module, {
    anchor: invite.anchor,
    coordinator: invite.coordinator.identity,
    knockId: options.knockId,
    advert: fromBase64Url(first.prekey),
    answer: utf8.encode(reply),
    wasmBinary: options.wasmBinary,
  });
  await carrier.send(
    json({
      envelope: sealed.envelope,
      capsule: sealed.capsule.toBase64(BASE64URL),
      body: sealed.body.toBase64(BASE64URL),
    }),
  );
  const outcome = parse(await nextMessage(carrier, options.signal));
  if (outcome.joined !== true)
    // When this browser refused the room over its link, that is the reason.
    await group.waitForAdmission(
      invite,
      AbortSignal.abort(
        Error(
          typeof outcome.refused === "string"
            ? outcome.refused
            : "The room did not admit this arrival.",
        ),
      ),
    );
  if (!options.returning) await group.waitForAdmission(invite, options.signal);
  return { group, invite };
}

// ---------------------------------------------- in-band forwarding

/** Records a door session may carry each way in-band: an admission takes
 * three, a little room for what trickles in. */
export const LINK_CARRIER_RECORDS = 64;
/** Bytes one in-band door session may carry each way. */
export const LINK_CARRIER_BYTES = 1024 * 1024;

/**
 * A carrier over the holder's link to the coordinator: `door-admit` records
 * one way and `door-reply` records the other, numbered per knock. Its inbox
 * is bounded: a peer that sends more records or bytes than a door session
 * can carry ends the session.
 */
export class LinkCarrier implements IntroductionCarrier {
  private seq = 0;
  private expected = 0;
  private received = 0;
  private readonly inbox: Uint8Array[] = [];
  private wake?: () => void;
  private done?: Error;
  constructor(
    private readonly knock: string,
    private readonly kind: "door-admit" | "door-reply",
    private readonly route: (frame: {
      kind: string;
      knock: string;
      seq?: number;
      bytes?: Uint8Array<ArrayBuffer>;
    }) => Promise<void>,
    /** The first number this end sends, and the first it expects. */
    sendFirst = 0,
    receiveFirst = 0,
  ) {
    this.seq = sendFirst;
    this.expected = receiveFirst;
  }
  send(message: Uint8Array) {
    if (this.done) return Promise.reject(this.done);
    return this.route({
      kind: this.kind,
      knock: this.knock,
      seq: this.seq++,
      bytes: Uint8Array.from(message),
    });
  }
  /** A record from the other end, in order. */
  push(seq: number, bytes: Uint8Array) {
    if (this.done) return;
    if (seq !== this.expected) {
      this.cancel(Error("A door record arrived out of order."));
      return;
    }
    this.received += bytes.length;
    if (
      seq >= LINK_CARRIER_RECORDS ||
      this.received > LINK_CARRIER_BYTES ||
      this.inbox.length >= 8
    ) {
      this.cancel(Error("The door session sent more than it may."));
      return;
    }
    this.expected++;
    this.inbox.push(bytes);
    this.wake?.();
  }
  cancel(reason = Error("The door session was cancelled.")) {
    if (this.done) return;
    this.done = reason;
    this.wake?.();
  }
  async *receive(signal: AbortSignal) {
    for (;;) {
      while (this.inbox.length) yield this.inbox.shift()!;
      if (this.done) throw this.done;
      signal.throwIfAborted();
      await new Promise<void>((resolve, reject) => {
        this.wake = resolve;
        signal.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        });
      });
    }
  }
  close() {
    if (this.done) return;
    this.done = Error("The door session closed.");
    void this.route({ kind: "door-cancel", knock: this.knock }).catch(() => {});
    this.wake?.();
  }
}

/** Relay a door session to the coordinator and back, unread. */
export async function forwardAdmission(
  carrier: IntroductionCarrier,
  link: LinkCarrier,
  request: DoorRequest,
  signal: AbortSignal,
): Promise<void> {
  await link.send(json(request));
  const up = (async () => {
    for await (const message of carrier.receive(signal))
      await link.send(message);
  })();
  try {
    for await (const message of link.receive(signal)) {
      await carrier.send(message);
      const outcome = (() => {
        try {
          return parse(message);
        } catch {
          return {};
        }
      })();
      if (outcome.joined === true || typeof outcome.refused === "string")
        return;
    }
  } finally {
    void up.catch(() => {});
  }
}

// ------------------------------------------------------------- holder

export type DoorHolding = {
  sdk: Parameters<typeof openDoorSession>[1]["sdk"];
  wasmBinary?: ArrayBuffer | Uint8Array;
  origin: string;
  pin: Uint8Array;
  anchor: string;
  door: DoorRecord;
  doorKey: DoorSigningKey;
  refusals: DoorRefusals;
  /** Run the exchange: here when this holder coordinates, else forwarded. */
  admit(
    request: DoorRequest,
    carrier: IntroductionCarrier,
    knockId: string,
    signal: AbortSignal,
  ): Promise<void>;
  onStep?(step: "refused" | "busy" | "admitted" | "failed"): void;
};

/**
 * A carrier whose first message goes out with the holder's signed hello, in
 * one record. A successor's proof that does not fit what is left of the
 * knock is left out: the arrival then checks the successor over its link.
 */
function helloCarrier(
  channel: DoorChannel,
  hello: () => Promise<Record<string, unknown>>,
): IntroductionCarrier {
  const inner = channelCarrier(channel);
  let introduced = false;
  return {
    async send(message: Uint8Array) {
      if (introduced) return inner.send(message);
      const fields = carryFields(message);
      const record = { ...(await hello()), ...fields };
      try {
        // The outcome still needs a cell after this record.
        await channel.send(record, 1);
      } catch (error) {
        const offer = fields.m as Record<string, unknown> | undefined;
        if (!(error instanceof DoorBudgetExceeded) || !offer?.proof)
          throw error;
        const { proof: _, ...rest } = offer;
        await channel.send({ ...record, m: rest }, 1);
      }
      introduced = true;
    },
    receive: (signal: AbortSignal) => inner.receive(signal),
    close: () => inner.close(),
  };
}

/** Answer one knock as the door's holder. Never throws. */
export async function serveKnock(
  knock: DoorKnock,
  socket: DoorSignaling,
  holding: DoorHolding,
): Promise<void> {
  const signal = AbortSignal.timeout(58_000);
  const busy = holding.refusals.busy;
  const channel = await holdDoorSession(knock, {
    sdk: holding.sdk,
    wasmBinary: holding.wasmBinary,
    origin: holding.origin,
    pin: holding.pin,
    signalingKey: socket.loginKey,
    refusals: holding.refusals,
    signal,
  }).catch(() => undefined);
  if (!channel) {
    holding.onStep?.(busy ? "busy" : "refused");
    return;
  }
  const carrier = helloCarrier(channel, () =>
    signHello(channel, holding.anchor, holding.door, holding.doorKey),
  );
  try {
    // The arrival asks first; the hello comes with the room's answer.
    const request = doorRequest(await channel.receive());
    await holding.admit(request, carrier, knock.knockId, signal);
    holding.onStep?.("admitted");
    // The arrival ends the knock once it checked its admission.
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      knock.ended,
      new Promise((resolve) => (timer = setTimeout(resolve, 15_000))),
    ]).finally(() => clearTimeout(timer));
  } catch {
    holding.onStep?.("failed");
    await channel.send({ t: "refuse" }).catch(() => {});
  } finally {
    if (knock.isOpen) knock.end("gone");
    carrier.close();
  }
}

// ------------------------------------------------------------ arrival

export type DoorArrival = {
  sdk: typeof import("../session");
  module: GroupEnvelopeModule;
  wasmBinary?: ArrayBuffer | Uint8Array;
  /** The two-word name and the PIN words, as typed. */
  name: string;
  pin: string;
  /** Signal-role entries of the signed directory. */
  instances: readonly DoorInstance[];
  /** The arrival's room, made once the invitation names it. */
  group(invite: DynamicGroupInvite, origin: string): Promise<JoiningGroup>;
  signal: AbortSignal;
  /** Return to a paused seat instead of joining. */
  seat?: string;
  onStep?(
    step: "finding" | "checking" | "confirming" | "waiting" | "retrying",
    detail?: string,
  ): void;
  /** For tests: open a door socket another way. */
  connect?(url: string, origin: string): Promise<DoorSignaling>;
  /** How long to keep trying when nobody holds the door (10 minutes). */
  patienceMs?: number;
  retryMs?: number;
  /** The first wait before knocking again at a busy rank (1 s, doubling). */
  busyMs?: number;
};
export type DoorEntry = {
  group: JoiningGroup;
  invite: DynamicGroupInvite;
  origin: string;
  door: DoorRecord;
  keys: Awaited<ReturnType<(typeof import("../session"))["deriveOneRoomDoor"]>>;
};

/** How long an instance's answer counts when another rank answers too. */
const ANSWERED_MS = 2 * 60_000;
/** The longest wait before knocking again at a busy rank. */
const BUSY_MAX_MS = 15_000;

/**
 * Join a room by its words and PIN: derive the door's keys, rank instances
 * with pickForRoom, knock at the top three, run the PIN session, and let the
 * coordinator admit this browser. Once the certified chain shows the
 * admission through this door, the knock ends and the socket closes.
 *
 * An arrival moves to the next rank only when a rank answers that nobody
 * holds the door there (`absent`) or its instance cannot be reached. A rank
 * that answers `busy`, or ends a knock early, is asked again with backoff:
 * a squatter at a lower rank never gets an arrival because the door above
 * it was busy. Answers from two ranks within a few minutes mean two
 * browsers hold this door: the entry stops with `DoorSquatted`.
 */
export async function enterThroughDoor(
  options: DoorArrival,
): Promise<DoorEntry> {
  const { sdk, signal } = options;
  options.onStep?.("finding");
  // The page's own pinned bytes, as the room's transport uses them.
  options = {
    ...options,
    wasmBinary: options.wasmBinary ?? (await roomWasmBinary()),
  };
  const keys = await sdk.deriveOneRoomDoor(options.name, options.pin, {
    wasmBinary: options.wasmBinary,
  });
  const until = Date.now() + (options.patienceMs ?? 10 * 60_000);
  const down = new Set<string>();
  // Instances whose door answered, and when.
  const answered = new Map<string, number>();
  const answer = (origin: string) => {
    const now = Date.now();
    for (const [other, at] of answered)
      if (now - at > ANSWERED_MS) answered.delete(other);
    answered.set(origin, now);
    if (answered.size > 1) throw new DoorSquatted();
  };
  const pause = (ms: number) =>
    new Promise<void>((resolve, reject) => {
      const timer = setTimeout(resolve, ms);
      signal.addEventListener(
        "abort",
        () => {
          clearTimeout(timer);
          reject(signal.reason);
        },
        { once: true },
      );
    });
  for (;;) {
    signal.throwIfAborted();
    const ranked = sdk
      .pickForRoom(
        options.instances,
        "signal",
        Uint8Array.fromHex(keys.locator),
        down,
      )
      .slice(0, 3);
    for (const instance of ranked) {
      let busy = 0;
      for (;;) {
        signal.throwIfAborted();
        let socket: DoorSignaling;
        try {
          socket = options.connect
            ? await options.connect(instance.roles.signal!.url, instance.origin)
            : await DoorSignaling.connect(instance.roles.signal!.url, {
                signal,
              });
        } catch {
          // Unreachable: as after an instance's death, the next rank.
          signal.throwIfAborted();
          break;
        }
        let ended: DoorKnockEnded | undefined;
        try {
          const entry = await knockOnce(
            socket,
            instance.origin,
            keys,
            options,
            () => answer(instance.origin),
          );
          if (entry) return entry;
        } catch (error) {
          signal.throwIfAborted();
          if (!(error instanceof DoorKnockEnded)) throw error;
          ended = error;
        } finally {
          socket.disconnect();
        }
        if (!ended) break; // absent: nobody holds the door here
        // Busy, or a knock that ended early: this rank answered. Ask it
        // again, never the rank below.
        answer(instance.origin);
        const wait = Math.min(
          BUSY_MAX_MS,
          Math.max(
            (ended.retryAfterSeconds ?? 0) * 1000,
            (options.busyMs ?? 1000) * 2 ** busy++,
          ),
        );
        if (Date.now() + wait > until) throw ended;
        options.onStep?.("retrying", ended.message);
        await pause(wait);
      }
    }
    if (Date.now() + (options.retryMs ?? 30_000) > until)
      throw new DoorAbsent();
    options.onStep?.("waiting", new DoorAbsent().message);
    await pause(options.retryMs ?? 30_000);
  }
}

async function knockOnce(
  socket: DoorSignaling,
  origin: string,
  keys: DoorEntry["keys"],
  options: DoorArrival,
  answered: () => void,
): Promise<DoorEntry | undefined> {
  const knock = socket.knock(keys.locator);
  let channel: DoorChannel;
  try {
    options.onStep?.("checking");
    channel = await openDoorSession(knock, {
      sdk: options.sdk,
      wasmBinary: options.wasmBinary,
      origin,
      pin: keys.pin,
      signalingKey: socket.loginKey,
      signal: options.signal,
    });
  } catch (error) {
    if (error instanceof DoorKnockEnded) {
      if (error.reason === "absent") return undefined;
      if (error.reason === "refused") throw new DoorPinRefused();
      throw error;
    }
    if (error instanceof DoorHandshakeFailed) {
      // The holder's own end of the knock, not the PIN: answered, retry.
      if (error.cause instanceof DoorKnockEnded) throw error.cause;
      throw new DoorPinRefused();
    }
    throw error;
  }
  answered();
  let carrier: IntroductionCarrier | undefined;
  try {
    // Ask at once; the holder's hello comes with the room's answer.
    await channel.send(
      options.seat
        ? { t: "request", kind: "return", seat: options.seat }
        : { t: "request", kind: "join" },
    );
    const record = await channel.receive();
    if (record.t === "refuse")
      throw Error("The room did not admit this arrival.");
    const hello = await readHello(channel, record, keys.locatorCommitment);
    const first = carried(record);
    if (!first) throw Error("The door sent no invitation.");
    carrier = channelCarrier(channel, first);
    options.onStep?.("confirming");
    // From here on a typed-PIN arrival is a link arrival that knows its
    // anchor: the room's one admission runs over its first link.
    const { group, invite } = await joinThroughCarrier(carrier, {
      group: (invite) => options.group(invite, origin),
      module: options.module,
      room: { anchor: hello.anchor },
      knockId: knock.knockId,
      returning: !!options.seat,
      door: {
        locatorCommitment: keys.locatorCommitment,
        doorKey: hello.door.doorKey!,
      },
      wasmBinary: options.wasmBinary,
      signal: options.signal,
    });
    knock.end("done");
    return { group, invite, origin, door: hello.door, keys };
  } finally {
    if (knock.isOpen) knock.end("gone");
    if (carrier) carrier.close();
    else void channel.destroy().catch(() => {});
  }
}
