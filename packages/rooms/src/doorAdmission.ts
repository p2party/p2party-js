/**
 * A door as an introduction carrier (spec sections 3 and 8).
 *
 * A door only carries: it proves that both ends know a secret, hands a
 * typed-PIN arrival the room's invitation, and takes the signalling of one
 * WebRTC link between the arrival and the coordinator across an
 * {@link IntroductionCarrier} (linkExchange.ts). The room's admission runs
 * over that link (linkAdmission.ts), as it does for an invitation link.
 *
 * At the words-and-PIN door the carrier is the PIN session between the
 * arrival and the member holding the door; when that holder is not the
 * coordinator, it forwards the exchange in-band over its own link to the
 * coordinator (`door-admit`, `door-reply` and `door-cancel` records).
 *
 * The holder's hello, signed with the door key inside the completed
 * session, names the coordinator the arrival is sent to and the head it
 * coordinates: an arrival that typed words knows nothing else of the room,
 * so for this one step it trusts the holder, a member the room gave the
 * door to. The coordinator's offer carries a one-time admission prekey in
 * the envelope advertisement format (X25519, ML-KEM-1024 and HQC-5). The
 * arrival seals its answer and every candidate to that prekey with
 * `from = SHA-512(knockId)`: the holder relays them but cannot read them
 * (R2).
 */
import { joinBytes, randomBytes, sha512 } from "@p2party/crypto";
import { pickForRoom } from "@p2party/net";
import { admissionCharged, DoorUnanswered } from "./admissionLanes";
import type { ServerDescriptor } from "@p2party/protocol";
import { deriveOneRoomDoor, type OneRoomDoorKeys } from "./oneRoomKeys";
import type { DynamicGroup, DynamicGroupInvite } from "./dynamicGroupTransport";
import {
  sdkGroupEnvelopes,
  type GroupEnvelopeModule,
} from "./groupEnvelopeApi";
import { memberDigest } from "./groupEnvelopeSession";
import { groupPolicyDigest } from "./groupMessagePolicy";
import { readRollingInvite } from "./rollingGroupInvite";
import {
  isGroupIdentity,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import { isRollingDigest } from "./rollingGroupProtocol";
import {
  doorRecord,
  type DoorRecord,
  type RollingMember,
  type RollingView,
} from "./rollingGroupMembership";
import {
  DoorKnockEnded,
  DoorSignaling,
  signDoor,
  verifyDoor,
  type DoorKnock,
  type DoorSigningKey,
} from "./doorSignaling";
import {
  DoorHandshakeFailed,
  DoorRefusals,
  holdDoorSession,
  openDoorSession,
  type DoorChannel,
} from "./doorSession";
import { roomWasmBinary } from "./services";
import { waitForService } from "./hostedBlindChat";
import type { GroupEntry } from "./groupIntroduction";
import { memorySeat, type JoinSeat } from "./joinSeat";
import {
  deriveLinkDoor,
  linkDoorInstances,
  sameDoorRecord,
  type DoorKeys,
} from "./linkDoor";
import { ControlLane } from "./controlLane";
import {
  DoorAbsent,
  DoorPinRefused,
  DoorSquatted,
  problemOf,
  retryHelps,
  type RoomStepReport,
} from "./connectionProblems";
import type { AdmissionDoor } from "./linkAdmission";
import { OperatorRelay } from "./operatorRelay";
import { DoorIceSignal } from "./doorIceSignal";
import {
  answerLink,
  exchangeMessage,
  offerLink,
  readExchangeMessage,
  type AdmittingGroup,
  type IntroductionCarrier,
  type JoiningGroup,
  type KnownRoom,
} from "./linkExchange";
import { BASE64URL, fromBase64Url } from "@p2party/protocol";

/** A signal-role entry of the signed directory, as pickForRoom ranks it. */
export type DoorInstance = {
  origin: string;
  operator: Pick<ServerDescriptor["operator"], "key" | "name">;
  roles: Pick<ServerDescriptor["roles"], "signal" | "lookup" | "relay">;
};

/** The coordinator and head an arrival already holds: a link's, or the ones
 * a returning member stored. */
export type DoorKnows = { coordinator: string; head: string };
/** What an arrival asks of the room behind a door. A room whose coordinator
 * is no longer the one in `knows` answers with the proof of its successor. */
export type DoorRequest =
  | { t: "request"; kind: "join"; knows?: DoorKnows }
  | { t: "request"; kind: "return"; seat: string; knows: DoorKnows };
/** Read an untrusted door request, strictly. */
export function doorRequest(value: unknown): DoorRequest {
  const r = value as { t?: unknown; kind?: unknown; seat?: unknown } & {
    knows?: Partial<DoorKnows>;
  };
  const knows =
    r?.knows === undefined
      ? undefined
      : isGroupIdentity(r.knows?.coordinator) && isRollingDigest(r.knows.head)
        ? { coordinator: r.knows.coordinator, head: r.knows.head }
        : null;
  if (r?.t === "request" && knows !== null) {
    if (r.kind === "return" && isGroupIdentity(r.seat) && knows)
      return { t: "request", kind: "return", seat: r.seat, knows };
    if (r.kind === "join")
      return { t: "request", kind: "join", ...(knows && { knows }) };
  }
  throw Error("Invalid door request.");
}

/** A message short enough for a door session's unpadded lane: a candidate
 * or the outcome. Binary messages (pieces of a proof) go there too. */
const DOOR_SHORT_JSON = 1024;
/** A message in a cell record: a JSON object as itself (`m`), anything
 * else as base64url (`d`). */
function carryFields(message: Uint8Array): Record<string, unknown> {
  const value = readExchangeMessage(message);
  return message[0] === 0x7b
    ? { m: value }
    : { d: message.toBase64(BASE64URL) };
}
/** The carried message of a cell record, if it has one. */
function carried(record: Record<string, unknown>) {
  if (record.m && typeof record.m === "object" && !Array.isArray(record.m))
    return exchangeMessage(record.m);
  if (typeof record.d === "string") return fromBase64Url(record.d);
  return undefined;
}
/**
 * The door session as a carrier. The offer and the answer travel in
 * uniform cells; candidates, the outcome and the pieces of a proof as short
 * unpadded records. A message that arrived with the holder's hello comes
 * first.
 */
export function channelCarrier(
  channel: DoorChannel,
  first?: Uint8Array,
): IntroductionCarrier {
  let waiting = first;
  return {
    send: (message) =>
      message[0] !== 0x7b || message.length <= DOOR_SHORT_JSON
        ? channel.short(message)
        : channel.send({ t: "carry", ...carryFields(message) }),
    async *receive(signal) {
      if (waiting) {
        const message = waiting;
        waiting = undefined;
        yield message;
      }
      for (;;) {
        signal.throwIfAborted();
        const record = await channel.receive();
        const bytes =
          record.t === "short"
            ? (record.bytes as Uint8Array)
            : record.t === "carry"
              ? carried(record)
              : undefined;
        if (!bytes) throw Error("Unexpected door message.");
        yield bytes;
      }
    },
    close: () => void channel.destroy().catch(() => {}),
  };
}

// --------------------------------------------------------------- hello

/**
 * What a holder's hello signs with the door key: this session's binding,
 * the door it holds, and the coordinator, with its connection certificate,
 * at the anchor and head it sends the arrival to. A browser that knows the
 * door's words but not its certified key cannot make one for this room,
 * and nobody can swap the coordinator under a hello.
 */
const helloBytes = (
  binding: Uint8Array<ArrayBuffer>,
  door: DoorRecord,
  invite: Pick<DynamicGroupInvite, "anchor" | "head" | "coordinator">,
) =>
  joinBytes(
    binding,
    exchangeMessage([
      "p2party/door-hello/v4",
      invite.anchor,
      invite.head,
      invite.coordinator.identity,
      invite.coordinator.fingerprint,
      door.epoch,
      door.locatorCommitment,
      door.doorKey,
      door.by,
    ]),
  );
export async function signHello(
  channel: DoorChannel,
  door: DoorRecord,
  doorKey: DoorSigningKey,
  invite: Pick<DynamicGroupInvite, "anchor" | "head" | "coordinator">,
) {
  return {
    t: "hello",
    door,
    sig: (
      await signDoor(doorKey, helloBytes(channel.binding, door, invite))
    ).toBase64(BASE64URL),
  };
}
/**
 * Check a holder's hello and the offer it came with against the locator
 * this arrival knocked at: signed with the door key of a door record that
 * commits to it, inside this completed session, over exactly the anchor,
 * head and coordinator of the invitation in the same record. Anything else
 * is a squat, before any description is made.
 *
 * The hello only says which room, door and coordinator the holder presents.
 * That the room certifies them is checked against the chain, over the
 * arrival's first link (linkAdmission.ts).
 */
export async function readHello(
  channel: DoorChannel,
  record: Record<string, unknown>,
  locatorCommitment: string,
): Promise<{
  door: DoorRecord;
  invite: DynamicGroupInvite;
  offer: Uint8Array;
}> {
  const offer = record.m as Record<string, unknown> | undefined;
  if (
    record.t !== "hello" ||
    typeof record.sig !== "string" ||
    typeof offer?.invite !== "string"
  )
    throw Error("The door did not introduce its room.");
  const door = doorRecord(record.door);
  const invite = readRollingInvite(offer.invite);
  if (
    door.state !== "on" ||
    door.locatorCommitment !== locatorCommitment ||
    !(await verifyDoor(
      door.doorKey!,
      helloBytes(channel.binding, door, invite),
      fromBase64Url(record.sig),
    ))
  )
    throw new DoorSquatted();
  return { door, invite, offer: exchangeMessage(offer) };
}

// ------------------------------------- the sealed channel at a door

const knockDigest = (knockId: string) => sha512(fromBase64Url(knockId));

/** The secret an arrival and the coordinator share once the arrival
 * encapsulated to the coordinator's one-time prekey. */
type AdmissionSecret = {
  /** A 64-byte value only the two ends can compute for `label`. */
  receipt(label: Uint8Array): Promise<Uint8Array>;
  wipe(): void;
};
/** The coordinator's one-time admission prekey for one knock. */
export type AdmissionPrekey = {
  advert: Uint8Array;
  /** The secret of the capsule an arrival sealed to this prekey. */
  open(envelope: string, capsule: Uint8Array): Promise<AdmissionSecret>;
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
      open: (envelope, capsule) =>
        envelopes.openKey(from, Uint8Array.fromHex(envelope), capsule),
      destroy: () => envelopes.destroy(),
    };
  } catch (error) {
    envelopes.destroy();
    throw error;
  }
}
/** The arrival's capsule for the coordinator's prekey, and their secret. */
export type AdmissionCapsule = AdmissionSecret & {
  envelope: string;
  capsule: Uint8Array;
};
export async function sealAdmission(
  module: GroupEnvelopeModule,
  options: {
    anchor: string;
    coordinator: string;
    knockId: string;
    advert: Uint8Array;
    wasmBinary?: ArrayBuffer | Uint8Array;
  },
): Promise<AdmissionCapsule> {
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
    const id = randomBytes(64);
    const { key, capsules } = await envelopes.sealKey(
      id,
      [coordinator.bytes],
      AbortSignal.timeout(15_000),
    );
    const capsule = capsules.get(coordinator.hex);
    if (!capsule) {
      key.wipe();
      throw Error("The admission capsule is missing.");
    }
    return {
      envelope: id.toHex(),
      capsule,
      receipt: (label) => key.receipt(label),
      wipe() {
        key.wipe();
        envelopes.destroy();
      },
    };
  } catch (error) {
    envelopes.destroy();
    throw error;
  }
}

/** The first byte of a sealed message: `0x02 ‖ u32 seq ‖ AES-256-GCM`. */
const SEALED = 2;
const SEALED_DOMAIN = "p2party/door/sealed/v1";
/** What both ends hold of one knock, bound into its sealed channel. */
type SealedBinding = { knockId: string; anchor: string; coordinator: string };
/**
 * The sealed channel between an arrival and the coordinator: one lane each
 * way (controlLane.ts), under AES-256-GCM keys that HKDF-SHA-512 derives
 * from the admission capsule's secret, salted with the knock, the room's
 * anchor and both ends' identities. Each lane counts its own records, and
 * a receiver accepts only the next: a holder in between can drop a record,
 * which ends the channel, but cannot read, alter, insert, reorder or
 * replay one in either direction. Exported for the tests, which play a
 * coordinator that confirms another offer than the arrival was shown.
 */
export async function sealedLane(
  secret: AdmissionSecret,
  bound: SealedBinding,
  arrival: boolean,
): Promise<ControlLane> {
  const material = await secret.receipt(exchangeMessage(SEALED_DOMAIN));
  const [base, salt] = await Promise.all([
    crypto.subtle.importKey("raw", Uint8Array.from(material), "HKDF", false, [
      "deriveBits",
    ]),
    sha512(
      exchangeMessage([
        SEALED_DOMAIN,
        bound.knockId,
        bound.anchor,
        bound.coordinator,
        // The arrival's identity in this exchange, as the capsule names it.
        (await knockDigest(bound.knockId)).toHex(),
      ]),
    ),
  ]);
  material.fill(0);
  return ControlLane.create(
    {
      exportSecret: async (label) =>
        new Uint8Array(
          await crypto.subtle.deriveBits(
            {
              name: "HKDF",
              hash: "SHA-512",
              salt,
              info: new TextEncoder().encode(label),
            },
            base,
            256,
          ),
        ),
    },
    SEALED_DOMAIN + "/",
    ["arrival", "coordinator"],
    arrival,
    SEALED,
  );
}
/** What the two ends confirm to each other, sealed, before anything of the
 * offer is used: the invitation, the prekey and the proof it announced. */
const offerDigest = async (offer: Record<string, unknown>) =>
  (
    await sha512(
      exchangeMessage([
        "p2party/door/offer/v1",
        offer.invite,
        offer.prekey,
        (offer.proof as { pieces?: unknown } | undefined)?.pieces ?? null,
      ]),
    )
  ).toHex();
/** One reader for the life of a sealed end: its counters are the knock's. */
function singleReader() {
  let taken = false;
  return () => {
    if (taken) throw Error("A sealed door channel has one reader.");
    taken = true;
  };
}

/**
 * The coordinator's end of a door. Its offer leaves in the clear with the
 * prekey (a holder that forwards it signs the hello over it). The arrival's
 * first message carries its capsule, exactly once; from then on every
 * message is sealed, each way under its own key and counter. The first
 * sealed records are each end's digest of the offer: the coordinator ends
 * the exchange when the arrival saw another offer than it sent.
 */
export function sealedOffering(
  carrier: IntroductionCarrier,
  prekey: AdmissionPrekey,
  bound: SealedBinding,
): IntroductionCarrier {
  let offered: string | undefined;
  let secret: AdmissionSecret | undefined;
  let lane: ControlLane | undefined;
  let closed = false;
  // What this end has to say before the arrival's capsule is here.
  const waiting: Uint8Array[] = [];
  let last: Promise<unknown> = Promise.resolve();
  const sealed = (message: Uint8Array) => {
    const sent = last.then(async () => {
      if (!lane) throw Error("The sealed channel is closed.");
      await carrier.send(await lane.seal(message));
    });
    last = sent.catch(() => {});
    return sent;
  };
  const read = singleReader();
  return {
    async send(message) {
      if (closed) throw Error("The sealed channel is closed.");
      if (lane) return sealed(message);
      const offer = offered ? {} : readExchangeMessage(message);
      if (typeof offer.invite === "string") {
        const full = {
          ...offer,
          prekey: prekey.advert.toBase64(BASE64URL),
        };
        offered = await offerDigest(full);
        return carrier.send(exchangeMessage(full));
      }
      // A proof's pieces verify by themselves, and a refusal before any
      // offer has nothing to protect; everything else waits for the key.
      if (!offered || message[0] !== 0x7b) return carrier.send(message);
      waiting.push(Uint8Array.from(message));
    },
    async *receive(signal) {
      read();
      for await (const message of carrier.receive(signal)) {
        if (closed) throw Error("The sealed channel is closed.");
        if (lane) {
          // No second capsule, nothing in clear, nothing out of order.
          if (message[0] !== SEALED)
            throw Error("An unsealed message on a sealed door channel.");
          yield await lane.open(message);
          continue;
        }
        const first = readExchangeMessage(message);
        if (
          !offered ||
          typeof first.envelope !== "string" ||
          typeof first.capsule !== "string" ||
          typeof first.body !== "string"
        )
          throw Error("Invalid admission capsule.");
        secret = await prekey.open(
          first.envelope,
          fromBase64Url(first.capsule),
        );
        const opened = await sealedLane(secret, bound, false);
        const seen = readExchangeMessage(
          await opened.open(fromBase64Url(first.body)),
        );
        if (seen.offer !== offered)
          throw Error("The arrival was shown another offer.");
        lane = opened;
        await sealed(exchangeMessage({ offer: offered }));
        for (const queued of waiting.splice(0)) await sealed(queued);
      }
    },
    close() {
      closed = true;
      lane = undefined;
      secret?.wipe();
      secret = undefined;
      carrier.close();
    },
  };
}
/**
 * The arrival's end. It takes the prekey from the offer, sends its capsule
 * with its sealed digest of the offer, and hands the offer on only once the
 * coordinator confirmed, under the coordinator's key, that it is the offer
 * it sent. Everything after is sealed each way: a description, a candidate,
 * the end of candidates or an outcome reaches the exchange only
 * authenticated. A proof's pieces pass as they are: they verify themselves.
 */
export function sealedAnswering(
  carrier: IntroductionCarrier,
  options: {
    module: GroupEnvelopeModule;
    knockId: string;
    wasmBinary?: ArrayBuffer | Uint8Array;
  },
): IntroductionCarrier {
  let secret: AdmissionCapsule | undefined;
  let lane: ControlLane | undefined;
  let closed = false;
  let last: Promise<unknown> = Promise.resolve();
  const read = singleReader();
  return {
    async *receive(signal) {
      read();
      let offer: Record<string, unknown> | undefined;
      let confirmed = false;
      const pieces: Uint8Array[] = [];
      for await (const message of carrier.receive(signal)) {
        if (closed) throw Error("The sealed channel is closed.");
        if (!offer) {
          const first = readExchangeMessage(message);
          if (
            typeof first.invite !== "string" ||
            typeof first.prekey !== "string"
          ) {
            // No offer: a refusal, which the exchange reports.
            yield message;
            continue;
          }
          offer = first;
          const invite = readRollingInvite(first.invite);
          secret = await sealAdmission(options.module, {
            anchor: invite.anchor,
            coordinator: invite.coordinator.identity,
            knockId: options.knockId,
            advert: fromBase64Url(first.prekey),
            wasmBinary: options.wasmBinary,
          });
          lane = await sealedLane(
            secret,
            {
              knockId: options.knockId,
              anchor: invite.anchor,
              coordinator: invite.coordinator.identity,
            },
            true,
          );
          await carrier.send(
            exchangeMessage({
              envelope: secret.envelope,
              capsule: secret.capsule.toBase64(BASE64URL),
              body: (
                await lane.seal(
                  exchangeMessage({ offer: await offerDigest(first) }),
                )
              ).toBase64(BASE64URL),
            }),
          );
          continue;
        }
        if (!confirmed && message[0] === 1) {
          // A piece of a successor's proof, sent before the capsule arrived.
          pieces.push(message);
          continue;
        }
        if (!lane || message[0] !== SEALED)
          throw Error("An unsealed message on a sealed door channel.");
        const plain = await lane.open(message);
        if (confirmed) {
          yield plain;
          continue;
        }
        if (readExchangeMessage(plain).offer !== (await offerDigest(offer)))
          throw Error("The coordinator sent another offer.");
        confirmed = true;
        const { prekey: _, ...rest } = offer;
        yield exchangeMessage(rest);
        yield* pieces.splice(0);
      }
    },
    send(message) {
      // One at a time: the coordinator opens them in order.
      const sent = last.then(async () => {
        if (!lane) throw Error("The door sent no prekey.");
        await carrier.send(await lane.seal(message));
      });
      last = sent.catch(() => {});
      return sent;
    },
    close() {
      closed = true;
      lane = undefined;
      secret?.wipe();
      secret = undefined;
      carrier.close();
    },
  };
}

// --------------------------------------------- the exchange at a door

/**
 * The coordinator's side of a door session: the shared exchange
 * (linkExchange.ts offerLink), with the arrival's half sealed to a one-time
 * prekey, and a successor's proof when the arrival names an earlier
 * coordinator.
 */
export async function admitThroughCarrier(
  carrier: IntroductionCarrier,
  request: DoorRequest,
  options: {
    group: AdmittingGroup & Pick<DynamicGroup, "createInvite">;
    module: GroupEnvelopeModule;
    anchor: string;
    coordinator: string;
    signer: RollingSigner;
    knockId: string;
    /** The door epoch the grant names, at the words-and-PIN door. */
    door?: number;
    /** This browser holds the door the guest knocked at, so it reached the
     * door's operator: their link may use that operator's relay. Not when
     * another member holds the door and forwards the session. */
    relay?: true;
    /** At a link's door: the link's certified ticket, whether the link is
     * reusable, and the check of the guest's proof that it holds the link
     * (groupIntroduction.ts verifyGuestReply). */
    link?: {
      ticket: string;
      reusable: boolean;
      verify(answer: string): Promise<string>;
    };
    /** The successor's proof, from the head the arrival holds: a link's,
     * or the one a returning member stored (linkAdmission.ts). */
    proof(known: {
      head: string;
      stored: boolean;
    }): Promise<Uint8Array | undefined>;
    wasmBinary?: ArrayBuffer | Uint8Array;
    signal: AbortSignal;
    /** How long the newcomer has to answer the invitation. */
    answerMs?: number;
  },
): Promise<void> {
  const returning = request.kind === "return";
  const { link } = options;
  if (link ? returning && !link.reusable : options.door === undefined)
    throw Error("This door does not answer that request.");
  const prekey = await admissionPrekey(options.module, options);
  let sealed: IntroductionCarrier | undefined;
  // Offered a link, the arrival owes the room an answer the room accepts:
  // until the room admitted it, any failure is charged to the arrival.
  let offered = false,
    answered = false;
  try {
    const { knows } = request;
    sealed = sealedOffering(carrier, prekey, options);
    await offerLink(sealed, {
      group: options.group,
      invite: async () => {
        const invite = await (link
          ? options.group.createInvite(
              undefined,
              link.ticket,
              false,
              link.reusable ? "member-link" : undefined,
              { link: true, relay: options.relay },
            )
          : options.group.createInvite(
              undefined,
              undefined,
              false,
              returning ? "door" : undefined,
              { door: options.door, relay: options.relay },
            ));
        offered = true;
        return invite;
      },
      afterAccept: async () => {
        answered = true;
      },
      ...(link && { verify: link.verify }),
      ...(knows &&
        knows.coordinator !== options.coordinator && {
          proof: () => options.proof({ head: knows.head, stored: returning }),
        }),
      returning,
      ...(returning && { seat: request.seat }),
      signal: options.signal,
      answerMs: options.answerMs,
    });
  } catch (cause) {
    throw offered && !answered ? new DoorUnanswered({ cause }) : cause;
  } finally {
    // The channel's keys go with the knock; the carrier is the caller's.
    sealed?.close();
    prekey.destroy();
  }
}

/** The arrival's side of a door session: the shared exchange
 * (linkExchange.ts answerLink), with its half sealed to the coordinator. */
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
    /** Sign the reply, at a link's door: the proof of holding the link. */
    prove?(reply: string): Promise<string>;
    /** The operator's relay grant this attempt may use for its link. */
    relay?: OperatorRelay;
    wasmBinary?: ArrayBuffer | Uint8Array;
    signal: AbortSignal;
  },
): Promise<{ group: JoiningGroup; invite: DynamicGroupInvite }> {
  const sealed = sealedAnswering(carrier, options);
  try {
    return await answerLink(sealed, options);
  } finally {
    sealed.close();
  }
}

// ---------------------------------------------- in-band forwarding

/** Records a door session may carry each way in-band: the offer, the
 * pieces of a proof, the answer, the outcome and what trickles in. */
export const LINK_CARRIER_RECORDS = 64;
/** Records it holds unread: a burst of candidates or of proof pieces. */
const LINK_CARRIER_UNREAD = 48;
/** Bytes one in-band door session may carry each way. */
export const LINK_CARRIER_BYTES = 1024 * 1024;

/**
 * A carrier over the holder's link to the coordinator: `door-admit` records
 * one way and `door-reply` records the other, numbered per knock. Its inbox
 * is bounded: a peer that sends more records or bytes than a door session
 * can carry, or more than this end reads, ends the session.
 */
export class LinkCarrier implements IntroductionCarrier {
  private seq = 0;
  private expected = 0;
  private received = 0;
  private readonly inbox: Uint8Array[] = [];
  private wake?: () => void;
  // Why this end stopped: an error, or true once the other end closed.
  private done?: Error | true;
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
    if (this.done)
      return Promise.reject(
        this.done === true ? Error("The door session closed.") : this.done,
      );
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
      this.inbox.length >= LINK_CARRIER_UNREAD
    ) {
      this.cancel(Error("The door session sent more than it may."));
      return;
    }
    this.expected++;
    this.inbox.push(bytes);
    this.wake?.();
  }
  /** The other end closed the session (`door-cancel`): what it sent is
   * still read, then the session ends. With `reason`, it ends in error. */
  cancel(reason?: Error) {
    if (this.done) return;
    this.done = reason ?? true;
    this.wake?.();
  }
  async *receive(signal: AbortSignal) {
    for (;;) {
      while (this.inbox.length) yield this.inbox.shift()!;
      if (this.done === true) return;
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
    this.done = true;
    void this.route({ kind: "door-cancel", knock: this.knock }).catch(() => {});
    this.wake?.();
  }
}

/**
 * Relay a door session to the coordinator and back. The holder reads the
 * arrival's request and the coordinator's offer, which it signs its hello
 * over; everything after is sealed between the two, so it learns no
 * description, no candidate and no outcome. The relay ends when the
 * coordinator closes its end, or with the arrival's knock.
 */
export async function forwardAdmission(
  carrier: IntroductionCarrier,
  link: LinkCarrier,
  request: DoorRequest,
  signal: AbortSignal,
): Promise<void> {
  await link.send(exchangeMessage(request));
  const pass = async (
    from: IntroductionCarrier,
    to: IntroductionCarrier,
  ): Promise<void> => {
    for await (const message of from.receive(signal)) await to.send(message);
  };
  const up = pass(carrier, link),
    down = pass(link, carrier);
  try {
    await Promise.race([up, down]);
  } finally {
    void up.catch(() => {});
    void down.catch(() => {});
  }
}

// ------------------------------------------------------------- holder

export type DoorHolding = {
  wasmBinary?: ArrayBuffer | Uint8Array;
  lookupUrls?(): string[];
  origin: string;
  pin: Uint8Array;
  anchor: string;
  door: DoorRecord;
  doorKey: DoorSigningKey;
  /** The coordinator this holder's certified view names, now. */
  coordinator(): RollingMember | undefined;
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
 * A carrier whose offer goes out with the holder's signed hello, in one
 * record. The holder vouches only for the coordinator of its own certified
 * view: an offer from anyone else is not passed on.
 */
function helloCarrier(
  channel: DoorChannel,
  holding: Pick<DoorHolding, "anchor" | "door" | "doorKey" | "coordinator">,
): IntroductionCarrier {
  const inner = channelCarrier(channel);
  let introduced = false;
  return {
    async send(message: Uint8Array) {
      const offer = introduced ? {} : readExchangeMessage(message);
      if (typeof offer.invite !== "string") return inner.send(message);
      const invite = readRollingInvite(offer.invite);
      const coordinator = holding.coordinator();
      if (
        invite.anchor !== holding.anchor ||
        coordinator?.identity !== invite.coordinator.identity ||
        coordinator.fingerprint !== invite.coordinator.fingerprint
      )
        throw Error("The offer is not from this room's coordinator.");
      introduced = true;
      await channel.send({
        ...(await signHello(channel, holding.door, holding.doorKey, invite)),
        m: offer,
      });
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
  const peerGone = new AbortController();
  void knock.ended.then((end) => {
    if (end.reason !== "done") peerGone.abort(end);
  });
  const signal = AbortSignal.any([
    peerGone.signal,
    AbortSignal.timeout(58_000),
  ]);
  const busy = holding.refusals.busy;
  const channel = await holdDoorSession(knock, {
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
  const carrier = helloCarrier(channel, holding);
  let ice: DoorIceSignal | undefined;
  try {
    // The arrival asks first; the hello comes with the room's answer.
    const record = await channel.receive();
    const request = doorRequest(record);
    if (record.iceSignal !== undefined) {
      if (!channel.useIceTransport)
        throw Error("The signaling channel is unavailable.");
      ice = new DoorIceSignal(signal, undefined, holding.lookupUrls?.());
      await ice.remote(record.iceSignal, "offer");
      await channel.send({
        t: "ice-signal-v1",
        description: await ice.local("answer"),
      });
      await ice.connected(false);
      channel.useIceTransport(ice);
    }
    await holding.admit(request, carrier, knock.knockId, signal);
    holding.onStep?.("admitted");
    // The arrival ends the knock once it checked its admission.
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      knock.ended,
      new Promise((resolve) => (timer = setTimeout(resolve, 15_000))),
    ]).finally(() => clearTimeout(timer));
  } catch (cause) {
    // Past its PIN, the arrival held the room's one admission and gave no
    // valid answer: that counts against the door's window.
    if (admissionCharged(cause)) holding.refusals.charge();
    holding.onStep?.("failed");
    await carrier
      .send(
        exchangeMessage({ refused: "The room did not admit this arrival." }),
      )
      .catch(() => {});
  } finally {
    if (knock.isOpen) knock.end("gone");
    carrier.close();
    ice?.close();
  }
}

// ------------------------------------------------------------ arrival

/** Which door an arrival knocks at. */
export type DoorAddress =
  /** The two-word name and the PIN words, as typed. */
  | { name: string; pin: string; link?: undefined }
  /** The invitation link this browser opened: its door comes from the
   * link's secret (linkDoor.ts), with no key stretching. */
  | { link: LinkAddress; name?: undefined; pin?: undefined };
/** A link that names its room: one with an authority. */
export type LinkAddress = GroupEntry & {
  authority: NonNullable<GroupEntry["authority"]>;
};
export type DoorArrival = DoorAddress & {
  wasmBinary?: ArrayBuffer | Uint8Array;
  /** Signal-role entries of the signed directory. A link's door is looked
   * for only at the operator that runs the link's introductions. */
  instances: readonly DoorInstance[];
  /**
   * The arrival's room, made once the invitation names it, as `restored`
   * (see `seatFor`): every attempt of one entry is the same identity, so a
   * room that had already added it gives it the same seat. At the typed
   * door, pass `keys` on as the room's `door.entered.keys`: the room then
   * does not derive them from the words a second time (an Argon2id run of
   * 64 MiB). A link's door has no words to hold, and passes none.
   */
  group(
    invite: DynamicGroupInvite,
    origin: string,
    keys: OneRoomDoorKeys | undefined,
    restored: Awaited<ReturnType<JoinSeat["own"]>>,
  ): Promise<JoiningGroup>;
  /** Where this entry keeps its identity between attempts and reloads: a
   * `GroupReload`, for one. Without it the identity lives as long as this
   * call. */
  seatFor?: JoinSeat;
  /** The room made for an attempt is the caller's to close (a link
   * arrival's, shared with its private introduction). */
  keepsRoom?: boolean;
  signal: AbortSignal;
  /** Return to a seat instead of joining: the seat's identity and the
   * view this member stored (`DynamicGroup.view()`). */
  seat?: { identity: string; view: RollingView };
  /** Progress of a return through a previously contacted door. A direct
   * attempt precedes TURN-assisted ICE, followed by eligible relayed data. */
  relayOnReturn?: { directTried: boolean; signalingTried: boolean };
  /** An accepted knock obtained a grant and is using it for this purpose. */
  onRoute?(route: "relay-signaling" | "relay-data" | "relay-busy"): void;
  /**
   * Where the entry is: `finding` (deriving the keys, reaching the door),
   * `checking` (the PIN session), `confirming` (the room admits this
   * browser), `waiting` (nobody holds the door; it is asked again), and
   * `retrying` (an attempt failed and another follows, with backoff),
   * `direct` (the operator refused this attempt a relay, `relay_busy`
   * included: it runs without one).
   * `report` says why, in codes for the page to word: with `retrying`, the
   * knock's end (`code`) or the attempt's `problem`; with `waiting`,
   * `door-absent`; with `direct`, `no-relay-free` or `no-relay`.
   */
  onStep?(
    step:
      "finding" | "checking" | "confirming" | "waiting" | "retrying" | "direct",
    report?: RoomStepReport,
  ): void;
  /** For tests: open a door socket another way. */
  connect?(url: string, origin: string): Promise<DoorSignaling>;
  /** How long to keep trying when nobody holds the door (10 minutes). */
  patienceMs?: number;
  /** The wait before knocking again when nobody holds the door (30 s). A
   * returning member passes a function: a new host may open the door at
   * any moment. */
  retryMs?: number | (() => number);
  /** The first wait before knocking again at a busy rank (1 s, doubling). */
  busyMs?: number;
};
export type DoorEntry = {
  group: JoiningGroup;
  invite: DynamicGroupInvite;
  origin: string;
  door: DoorRecord;
  /** The typed door's keys; a link's door has none to pass on. */
  keys?: OneRoomDoorKeys;
};
/** What one attempt needs of the door it knocks at. */
type Knocking = {
  keys: DoorKeys;
  typed?: OneRoomDoorKeys;
  /** A link's door: the record its holder must present, the link, its
   * certified ticket and the proof that this browser holds it. */
  link?: {
    record: DoorRecord;
    address: LinkAddress;
    ticket: string;
    prove(reply: string): Promise<string>;
  };
  seat: JoinSeat;
  /** An attempt whose door session opened failed: the next one asks the
   * operator for its relay (operatorRelay.ts). */
  relay?: true;
  /** A direct data connection has already been attempted using the relay
   * for a separate ICE exchange in this entry or return episode. */
  signalingTried?: boolean;
  /** The socket the room kept, with the relay grant its link runs over. */
  kept?: DoorSignaling;
};

/** How long an instance's answer counts when another rank answers too. */
const ANSWERED_MS = 2 * 60_000;
/** The longest wait before knocking again at a busy rank. */
const BUSY_MAX_MS = 15_000;

/**
 * Join a room through a door: by its words and PIN, or by the door of an
 * invitation link. Derive the door's keys, rank instances with pickForRoom,
 * knock at the top three, run the PIN session, and let the coordinator
 * admit this browser. Once the certified chain shows the admission through
 * this door, the knock ends and the socket closes.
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
  const { signal } = options;
  options.onStep?.("finding");
  // The page's own pinned bytes, as the room's transport uses them.
  options = {
    ...options,
    wasmBinary: options.wasmBinary ?? (await roomWasmBinary()),
  };
  const { link } = options;
  const typed = link
    ? undefined
    : await deriveOneRoomDoor(options.name, options.pin, {
        wasmBinary: options.wasmBinary,
      });
  const ownSeat = options.seatFor ? undefined : memorySeat(options.wasmBinary);
  const door: Knocking = {
    keys: typed!,
    typed,
    seat: options.seatFor ?? ownSeat!,
    ...(options.seat && options.relayOnReturn?.directTried && { relay: true }),
    signalingTried: options.seat
      ? options.relayOnReturn?.signalingTried
      : false,
  };
  if (link) {
    const [
      derived,
      { introductionCommitment, introductionContact, signGuestReply },
    ] = await Promise.all([
      deriveLinkDoor(link.secret, link.coordinator),
      import("./groupIntroduction"),
    ]);
    const ticket = await introductionCommitment(introductionContact(link));
    door.keys = derived.keys;
    door.link = {
      record: derived.record,
      address: link,
      ticket,
      prove: (reply) => signGuestReply(link, ticket, reply),
    };
  }
  const { keys } = door;
  // A link's door is held at its introductions' operator, nowhere else.
  const instances = link
    ? linkDoorInstances(link, options.instances)
    : options.instances;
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
  try {
    return await knocking();
  } finally {
    // An identity this call made lives no longer than the call.
    ownSeat?.wipe();
  }
  async function knocking(): Promise<DoorEntry> {
    for (;;) {
      signal.throwIfAborted();
      const ranked = pickForRoom(
        instances,
        "signal",
        Uint8Array.fromHex(keys.locator),
        down,
      ).slice(0, 3);
      for (const instance of ranked) {
        let busy = 0;
        // Why the last attempt at this rank failed, for the final error.
        let failure: unknown;
        for (;;) {
          signal.throwIfAborted();
          let socket: DoorSignaling;
          try {
            socket = options.connect
              ? await options.connect(
                  instance.roles.signal!.url,
                  instance.origin,
                )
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
              door,
              options,
              () => answer(instance.origin),
            );
            if (entry) return entry;
          } catch (error) {
            signal.throwIfAborted();
            if (error instanceof DoorKnockEnded) ended = error;
            // A failure another attempt cannot fix ends the entry. Anything
            // else (a link that did not open, a room that was busy, a holder
            // that went away) is tried again, like a busy door.
            else if (!retryHelps(problemOf(error))) throw error;
            else ended = new DoorKnockEnded("gone");
            failure = error;
          } finally {
            if (door.kept !== socket) socket.disconnect();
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
          if (Date.now() + wait > until) throw failure ?? ended;
          options.onStep?.(
            "retrying",
            failure instanceof DoorKnockEnded || !failure
              ? { code: ended.code }
              : { problem: problemOf(failure) },
          );
          await waitForService(wait, signal);
        }
      }
      const retryMs =
        typeof options.retryMs === "function"
          ? options.retryMs()
          : (options.retryMs ?? 30_000);
      if (Date.now() + retryMs > until) throw new DoorAbsent();
      options.onStep?.("waiting", { problem: new DoorAbsent().problem });
      await waitForService(retryMs, signal);
    }
  }
}

async function knockOnce(
  socket: DoorSignaling,
  origin: string,
  door: Knocking,
  options: DoorArrival,
  answered: () => void,
): Promise<DoorEntry | undefined> {
  const { keys, typed, link, seat } = door;
  const knock = socket.knock(keys.locator);
  let channel: DoorChannel;
  try {
    options.onStep?.("checking");
    channel = await openDoorSession(knock, {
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
  // A direct attempt through this door failed before: this one may run
  // over the operator's relay, if it has one for an accepted arrival.
  const relay = door.relay
    ? await OperatorRelay.request(socket, origin, options.signal, (code) => {
        options.onStep?.("direct", {
          code: code === "relay_busy" ? "no-relay-free" : "no-relay",
        });
        if (code === "relay_busy") options.onRoute?.("relay-busy");
      })
    : undefined;
  // The issuer's socket must stay open until the grant return is confirmed.
  if (relay) door.kept = socket;
  const relayForData = door.signalingTried ? relay : undefined;
  if (relay) options.onRoute?.(relayForData ? "relay-data" : "relay-signaling");
  let ice: DoorIceSignal | undefined;
  let carrier: IntroductionCarrier | undefined;
  // The room this attempt made, to close if the attempt fails: the next
  // attempt makes its own. A returning member's room is its own, and stays.
  let made: (JoiningGroup & { close?(): void }) | undefined;
  let admitted = false;
  let directTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    // Ask at once; the holder's hello comes with the room's answer.
    const stored = options.seat?.view;
    const request: DoorRequest = stored
      ? {
          t: "request",
          kind: "return",
          seat: options.seat!.identity,
          knows: { coordinator: stored.host, head: stored.head },
        }
      : {
          t: "request",
          kind: "join",
          // A link names the coordinator and the head it was made at.
          ...(link && {
            knows: {
              coordinator: link.address.coordinator,
              head: link.address.authority.parent,
            },
          }),
        };
    if (relay && !relayForData)
      ice = new DoorIceSignal(
        AbortSignal.any([options.signal, AbortSignal.timeout(50_000)]),
        relay.servers,
      );
    await channel.send(
      ice ? { ...request, iceSignal: await ice.local("offer") } : request,
    );
    let record = await channel.receive();
    if (record.t === "ice-signal-v1") {
      if (!ice || !channel.useIceTransport)
        throw Error("Unexpected ICE signaling answer.");
      await ice.remote(record.description, "answer");
      await ice.connected(true);
      channel.useIceTransport(ice);
      record = await channel.receive();
    } else if (ice) {
      // An older holder can still complete the ordinary direct admission.
      // Neither endpoint supplies TURN credentials to the room data link.
      ice.close();
    }
    if (record.t === "short")
      throw Error("The room did not admit this arrival.");
    const hello = await readHello(channel, record, keys.locatorCommitment);
    // Both ends derive a link's door record: only that one is the link's.
    if (link && !sameDoorRecord(hello.door, link.record))
      throw new DoorSquatted();
    carrier = channelCarrier(channel, hello.offer);
    options.onStep?.("confirming");
    // A mobile member has already exhausted its peer routes and private
    // introduction. Give the door's direct attempt a bounded turn. Ending
    // this knock also frees the holder for the next authenticated attempt.
    if (stored && options.relayOnReturn && !relay)
      directTimer = setTimeout(() => {
        if (knock.isOpen) knock.end("gone");
      }, 6500);
    // From here on a typed-PIN arrival is a link arrival that knows its
    // anchor: the room's one admission runs over its first link. A
    // returning member also knows its coordinator and head, and so does
    // an arrival at its link's door.
    const { group, invite } = await joinThroughCarrier(carrier, {
      group: async (invite) =>
        (made = await options.group(invite, origin, typed, await seat.own())),
      module: await sdkGroupEnvelopes(),
      room: stored
        ? {
            anchor: stored.anchor,
            groupId: stored.roomId,
            head: stored.head,
            coordinator: stored.host,
            view: stored,
          }
        : link
          ? {
              anchor: link.address.authority.anchor,
              groupId: link.address.groupId,
              head: link.address.authority.parent,
              coordinator: link.address.coordinator,
            }
          : { anchor: hello.invite.anchor },
      knockId: knock.knockId,
      returning: !!stored,
      door: link
        ? { link: true }
        : {
            locatorCommitment: keys.locatorCommitment,
            doorKey: hello.door.doorKey!,
          },
      ...(link && {
        ticket: {
          ticket: link.ticket,
          parent: link.address.authority.parent,
        },
        prove: link.prove,
      }),
      ...(relayForData && { relay: relayForData }),
      wasmBinary: options.wasmBinary,
      signal: options.signal,
    });
    knock.end("done");
    admitted = true;
    return { group, invite, origin, door: hello.door, keys: typed };
  } finally {
    clearTimeout(directTimer);
    if (!admitted) {
      door.relay = true;
      if (options.seat && options.relayOnReturn)
        options.relayOnReturn.directTried = true;
    }
    if (!admitted && ice) {
      door.signalingTried = true;
      if (options.seat && options.relayOnReturn)
        options.relayOnReturn.signalingTried = true;
    }
    ice?.close();
    if (relay && !relay.taken) relay.release();
    if (!admitted && !options.seat && !options.keepsRoom) made?.close?.();
    if (knock.isOpen) knock.end("gone");
    if (carrier) carrier.close();
    else void channel.destroy().catch(() => {});
  }
}
