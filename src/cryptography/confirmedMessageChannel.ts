import { selectMessageMlKem } from "./nativeMessageMlKem";
import { acquireMessageHqc } from "./messageKemWorker";
import { waitWithTransferAbort } from "../handlers/transferAbort";
import type { PqMessageKeyContext } from "./pqMessageKey";
import { RATCHET_ROOT_SUITE_MLKEM1024 } from "../utils/constants";
import { MAX_ROOM_FILE_WRITE } from "../sessionRoomFiles";
import { AsyncMutex } from "../utils/mutex";
import { snapshotByteInput } from "./byteInput";
import type { LibCrypto } from "./libcrypto";
import type { MlKemKeyPair } from "./mlkem";
import { fillRandomBytesInto } from "./random";
import {
  concatBytes,
  sha512,
  hkdfSha512Extract,
  hkdfSha512Expand,
} from "./webCryptoSha512";

export type ConfirmedMessageSuite = "mlkem1024-hqc5-v510-v1";

const ROOM_CONTROL_KINDS = [
  "membership",
  "introduction",
  "consent",
  "receipt",
  "keepalive",
  "pair-handshake",
  "ciphertext-fragment",
  "exchange",
] as const;
export type RoomControlKind = (typeof ROOM_CONTROL_KINDS)[number];
export interface AuthenticatedRoomControl {
  kind: RoomControlKind;
  bytes: Uint8Array;
}
/** Values come from the locally verified room policy and membership. All
 * digests are 64 bytes. Member digests designate logical peers, including on
 * coordinator-routed transports. An epoch change requires a fresh handshake. */
export interface ConfirmedMessagePolicy {
  roomAnchor: Uint8Array;
  policyDigest: Uint8Array;
  epoch: bigint;
  localMember: Uint8Array;
  remoteMember: Uint8Array;
  suite: ConfirmedMessageSuite;
}

export interface ConfirmedMessageChannel {
  /** Return an encrypted offer for the peer's next send, or its pending
   * confirmation. Re-delivery of exact control packets is safe. */
  prepare(): Promise<Uint8Array>;
  /** Independent authenticated control channel. The receiver dispatches only
   * the decoded control type. No control can open as an application message. */
  sealRoomControl(
    kind: RoomControlKind,
    bytes: Uint8Array,
  ): Promise<Uint8Array>;
  openRoomControl(packet: Uint8Array): Promise<AuthenticatedRoomControl>;
  acceptControl(frame: Uint8Array): Promise<Uint8Array | null>;
  /** Wait for a distinct, peer-confirmed exchange. Save and resend the returned
   * packet if delivery is interrupted. A replacement channel needs fresh keys. */
  seal(messageId: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;
  open(
    packet: Uint8Array,
  ): Promise<{ messageId: Uint8Array; plaintext: Uint8Array }>;
  destroy(): Promise<void>;
}

const text = (value: string) => new TextEncoder().encode(value);
const VERSION = text("p2party/confirmed-message/v1");
const CONTROL_BODY_BYTES = 16_384;
export const CONFIRMED_EXCHANGE_BYTES = CONTROL_BODY_BYTES + 28;
const OFFER = 1,
  ADVANCE = 2,
  CONFIRM = 3,
  RETIRE_NAMED = 4;
const CONTROL_HEADER = 9;
const MAX_COUNTER = (1n << 64n) - 1n;
const exact = (value: Uint8Array, name: string, size: number) =>
  snapshotByteInput(value, name, { exactLength: size });
const u64 = (value: bigint) => {
  if (typeof value !== "bigint" || value < 0n || value > MAX_COUNTER)
    throw new RangeError("invalid message exchange counter");
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, value);
  return bytes;
};
const equal = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((byte, i) => byte === b[i]);
const importAes = async (raw: Uint8Array) =>
  crypto.subtle.importKey("raw", Uint8Array.from(raw), "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
const importMac = async (raw: Uint8Array) =>
  crypto.subtle.importKey(
    "raw",
    Uint8Array.from(raw),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign", "verify"],
  );
const aesSeal = async (key: CryptoKey, aad: Uint8Array, body: Uint8Array) => {
  const iv = new Uint8Array(12);
  fillRandomBytesInto(iv);
  const bytes = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: Uint8Array.from(aad) },
    key,
    Uint8Array.from(body),
  );
  return concatBytes(iv, new Uint8Array(bytes));
};
const aesOpen = async (key: CryptoKey, aad: Uint8Array, packet: Uint8Array) => {
  if (packet.length < 28) throw new Error("invalid encrypted message packet");
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: Uint8Array.from(packet.subarray(0, 12)),
        additionalData: Uint8Array.from(aad),
      },
      key,
      Uint8Array.from(packet.subarray(12)),
    ),
  );
};

interface ExchangeKeys {
  payload: CryptoKey;
  confirmation: CryptoKey;
  namedRoot: Uint8Array;
  transcript: Uint8Array;
}
const tagMessage = (transcript: Uint8Array, party: number) =>
  concatBytes(transcript, Uint8Array.of(party));

// SP 800-227 §4.6.2 two-step key derivation (RFC 5869). Bind both public
// keys, both ciphertexts and all selected suite/session context as fixed info.
// This experimental room suite has no independent composite security analysis.
const deriveExchange = async (
  context: Uint8Array,
  publicKeys: Uint8Array,
  cts: Uint8Array,
  secrets: Uint8Array[],
) => {
  const transcript = await sha512(concatBytes(context, publicKeys, cts));
  const ikm = concatBytes(...secrets);
  let prk: Uint8Array | undefined;
  let output: Uint8Array | undefined;
  try {
    prk = await hkdfSha512Extract(new Uint8Array(64), ikm);
    output = await hkdfSha512Expand(
      prk,
      concatBytes(VERSION, text("/traffic-and-confirmation"), transcript),
      128,
    );
    return {
      payload: await importAes(output.subarray(0, 32)),
      confirmation: await importMac(output.subarray(32, 96)),
      namedRoot: output.slice(96),
      transcript,
    };
  } finally {
    ikm.fill(0);
    prk?.fill(0);
    output?.fill(0);
  }
};

interface ReceiveSlot {
  pairs: MlKemKeyPair[];
  publicKeys: Uint8Array;
  reply: Uint8Array;
  accepted?: Uint8Array;
  keys?: ExchangeKeys;
}
interface SendSlot {
  offer: Uint8Array;
  reply: Uint8Array;
  keys: ExchangeKeys;
  ready: boolean;
}

const namedTransport = Symbol("named-room-transport");
class MessageChannel implements ConfirmedMessageChannel {
  readonly #mutex = new AsyncMutex();
  readonly #kems;
  readonly #releaseWorker: () => void;
  #receive: ReceiveSlot | null = null;
  #send: SendSlot | null = null;
  #nextSend = 1n;
  #nextReceive = 1n;
  #wake = Promise.withResolvers<void>();
  #closed = false;
  #named = false;
  enableNamed(token: symbol) {
    if (token !== namedTransport) throw Error("Named transport required");
    this.#named = true;
  }
  #requireNamed() {
    if (!this.#named) throw Error("Named transport required");
  }

  readonly #controlOut: CryptoKey;
  readonly #controlIn: CryptoKey;
  readonly #roomControlOut: CryptoKey;
  readonly #roomControlIn: CryptoKey;
  readonly #outgoing: Uint8Array;
  readonly #incoming: Uint8Array;
  #roomControlCounter = 0n;
  #receivedControlHigh = 0n;
  #receivedControls = 0n;
  constructor(
    controlOut: CryptoKey,
    controlIn: CryptoKey,
    roomControlOut: CryptoKey,
    roomControlIn: CryptoKey,
    outgoing: Uint8Array,
    incoming: Uint8Array,
    module: LibCrypto,
    hqc: Awaited<ReturnType<typeof acquireMessageHqc>>,
  ) {
    this.#controlOut = controlOut;
    this.#controlIn = controlIn;
    this.#roomControlOut = roomControlOut;
    this.#roomControlIn = roomControlIn;
    this.#outgoing = outgoing;
    this.#incoming = incoming;
    this.#releaseWorker = hqc.release;
    this.#kems = [selectMessageMlKem(module), hqc.backend];
  }
  requireOpen() {
    if (this.#closed)
      throw new Error("message channel closed; authenticate the pair again");
  }
  #context(direction: Uint8Array, counter: bigint) {
    return concatBytes(direction, u64(counter));
  }
  #notify() {
    this.#wake.resolve();
    this.#wake = Promise.withResolvers<void>();
  }
  async #control(kind: number, counter: bigint, body: Uint8Array) {
    const contents = new Uint8Array(CONTROL_BODY_BYTES);
    contents[0] = kind;
    contents.set(u64(counter), 1);
    contents.set(body, CONTROL_HEADER);
    return aesSeal(this.#controlOut, this.#outgoing, contents);
  }
  async sealRoomControl(kind: RoomControlKind, bytes: Uint8Array) {
    const type = ROOM_CONTROL_KINDS.indexOf(kind);
    if (type < 0) throw new Error("unsupported room control kind");
    const payload = snapshotByteInput(bytes, "room control payload");
    return this.#mutex.runExclusive(async () => {
      this.requireOpen();
      const seq = this.#roomControlCounter + 1n;
      const body = concatBytes(Uint8Array.of(type), u64(seq), payload);
      try {
        const packet = await aesSeal(
          this.#roomControlOut,
          this.#outgoing,
          body,
        );
        this.requireOpen();
        this.#roomControlCounter = seq;
        return packet;
      } finally {
        body.fill(0);
        payload.fill(0);
      }
    });
  }
  async openRoomControl(packet: Uint8Array) {
    const wire = snapshotByteInput(packet, "room control packet");
    return this.#mutex.runExclusive(async () => {
      this.requireOpen();
      const body = await aesOpen(this.#roomControlIn, this.#incoming, wire);
      this.requireOpen();
      if (body.length < 9 || body[0] >= ROOM_CONTROL_KINDS.length)
        throw new Error("invalid authenticated room control");
      const seq = new DataView(body.buffer).getBigUint64(1);
      const window = 256n,
        distance = this.#receivedControlHigh - seq;
      if (
        seq === 0n ||
        distance >= window ||
        (distance >= 0n && ((this.#receivedControls >> distance) & 1n) !== 0n)
      )
        throw new Error("replayed room control");
      if (distance < 0n) {
        this.#receivedControls =
          -distance >= window
            ? 0n
            : BigInt.asUintN(256, this.#receivedControls << -distance);
        this.#receivedControlHigh = seq;
      }
      this.#receivedControls |= 1n << (this.#receivedControlHigh - seq);
      return { kind: ROOM_CONTROL_KINDS[body[0]], bytes: body.subarray(9) };
    });
  }
  async prepare() {
    return this.#mutex.runExclusive(async () => {
      this.requireOpen();
      if (this.#receive) return this.#receive.reply.slice();
      const pairs: MlKemKeyPair[] = [];
      try {
        for (const kem of this.#kems) pairs.push(await kem.generateKeyPair());
        const publicKeys = concatBytes(...pairs.map((pair) => pair.publicKey));
        const reply = await this.#control(OFFER, this.#nextReceive, publicKeys);
        this.requireOpen();
        this.#receive = { pairs, publicKeys, reply };
        return reply.slice();
      } catch (error) {
        for (const pair of pairs) pair.destroy();
        throw error;
      }
    });
  }
  async acceptControl(frame: Uint8Array) {
    const wire = exact(frame, "message control", CONTROL_BODY_BYTES + 28);
    return this.#mutex.runExclusive(async () => {
      this.requireOpen();
      const plain = await aesOpen(this.#controlIn, this.#incoming, wire);
      const kind = plain[0];
      const counter = new DataView(plain.buffer).getBigUint64(1);
      const keyBytes = this.#kems.reduce(
        (n, k) => n + k.suite.publicKeyBytes,
        0,
      );
      const ctBytes = this.#kems.reduce(
        (n, k) => n + k.suite.ciphertextBytes,
        0,
      );
      const length =
        kind === OFFER
          ? keyBytes
          : kind === ADVANCE
            ? ctBytes + 64
            : kind === CONFIRM
              ? 64
              : kind === RETIRE_NAMED
                ? 0
                : -1;
      if (
        counter === 0n ||
        length < 0 ||
        plain.subarray(CONTROL_HEADER + length).some((byte) => byte !== 0)
      )
        throw new Error("invalid message exchange control");
      const expected =
        kind === ADVANCE || kind === RETIRE_NAMED
          ? this.#nextReceive
          : this.#nextSend;
      if (counter < expected) return null;
      if (counter !== expected)
        throw new Error("unexpected message exchange counter");
      const value = plain.subarray(CONTROL_HEADER, CONTROL_HEADER + length);
      if (kind === RETIRE_NAMED) {
        this.commitNamedReceive(counter);
        return null;
      }
      if (kind === OFFER) return this.#acceptOffer(counter, value);
      if (kind === ADVANCE) return this.#acceptAdvance(counter, value, ctBytes);
      const slot = this.#send;
      if (
        !slot ||
        !(await crypto.subtle.verify(
          "HMAC",
          slot.keys.confirmation,
          value,
          tagMessage(slot.keys.transcript, CONFIRM),
        ))
      )
        throw new Error("peer did not confirm the message exchange");
      this.requireOpen();
      slot.ready = true;
      this.#notify();
      return null;
    });
  }
  async #acceptOffer(counter: bigint, offer: Uint8Array) {
    if (this.#send) {
      if (!equal(this.#send.offer, offer))
        throw new Error("conflicting message exchange offer");
      return this.#send.reply.slice();
    }
    let candidate: ExchangeKeys | undefined;
    const results = [];
    let offset = 0;
    try {
      for (const kem of this.#kems) {
        const pk = offer.subarray(offset, offset + kem.suite.publicKeyBytes);
        offset += pk.length;
        results.push(await kem.encapsulate(pk));
      }
      const cts = concatBytes(...results.map((r) => r.ciphertext));
      const keys = (candidate = await deriveExchange(
        this.#context(this.#outgoing, counter),
        offer,
        cts,
        results.map((r) => r.sharedSecret),
      ));
      const mac = new Uint8Array(
        await crypto.subtle.sign(
          "HMAC",
          keys.confirmation,
          tagMessage(keys.transcript, ADVANCE),
        ),
      );
      const reply = await this.#control(
        ADVANCE,
        counter,
        concatBytes(cts, mac),
      );
      this.requireOpen();
      this.#send = { keys, reply, offer: offer.slice(), ready: false };
      candidate = undefined;
      return reply.slice();
    } finally {
      candidate?.namedRoot.fill(0);
      for (const result of results) result.destroy();
    }
  }
  async #acceptAdvance(counter: bigint, advance: Uint8Array, ctBytes: number) {
    const slot = this.#receive;
    if (!slot) throw new Error("message exchange offer missing");
    if (slot.accepted) {
      if (!equal(slot.accepted, advance))
        throw new Error("conflicting message advance");
      return slot.reply.slice();
    }
    let candidate: ExchangeKeys | undefined;
    const results = [];
    let offset = 0;
    try {
      for (const [i, kem] of this.#kems.entries()) {
        const ct = advance.subarray(offset, offset + kem.suite.ciphertextBytes);
        offset += ct.length;
        results.push(await kem.decapsulate(ct, slot.pairs[i].secretKey));
      }
      const keys = (candidate = await deriveExchange(
        this.#context(this.#incoming, counter),
        slot.publicKeys,
        advance.subarray(0, ctBytes),
        results.map((r) => r.sharedSecret),
      ));
      if (
        !(await crypto.subtle.verify(
          "HMAC",
          keys.confirmation,
          Uint8Array.from(advance.subarray(ctBytes)),
          tagMessage(keys.transcript, ADVANCE),
        ))
      )
        throw new Error("sender did not confirm the message exchange");
      const mac = new Uint8Array(
        await crypto.subtle.sign(
          "HMAC",
          keys.confirmation,
          tagMessage(keys.transcript, CONFIRM),
        ),
      );
      const reply = await this.#control(CONFIRM, counter, mac);
      this.requireOpen();
      for (const pair of slot.pairs) pair.destroy();
      slot.pairs = [];
      slot.keys = keys;
      slot.accepted = advance.slice();
      slot.reply = reply;
      candidate = undefined;
      return reply.slice();
    } finally {
      candidate?.namedRoot.fill(0);
      for (const r of results) r.destroy();
    }
  }
  seal(messageId: Uint8Array, plaintext: Uint8Array) {
    return this.sealMessage("message", messageId, plaintext);
  }
  async sealMessage(
    kind: "message" | "file-header",
    messageId: Uint8Array,
    plaintext: Uint8Array,
  ) {
    const id = exact(messageId, "message identifier", 64);
    const body = concatBytes(id, snapshotByteInput(plaintext, "message"));
    try {
      for (;;) {
        const next = await this.#mutex.runExclusive(async () => {
          this.requireOpen();
          if (!this.#send?.ready) return { wait: this.#wake.promise };
          const slot = this.#send;
          const bytes = await aesSeal(
            slot.keys.payload,
            concatBytes(slot.keys.transcript, text(kind)),
            body,
          );
          this.requireOpen();
          slot.keys.namedRoot.fill(0);
          this.#send = null;
          this.#nextSend++;
          return { bytes };
        });
        if (next.bytes) return next.bytes;
        await next.wait;
      }
    } finally {
      body.fill(0);
    }
  }
  open(packet: Uint8Array) {
    return this.openMessage("message", packet);
  }
  async openMessage(kind: "message" | "file-header", packet: Uint8Array) {
    const wire = snapshotByteInput(packet, "encrypted message");
    return this.#mutex.runExclusive(async () => {
      this.requireOpen();
      const slot = this.#receive;
      if (!slot?.keys)
        throw new Error("no confirmed message exchange for this recipient");
      const plain = await aesOpen(
        slot.keys.payload,
        concatBytes(slot.keys.transcript, text(kind)),
        wire,
      );
      if (plain.length < 64) {
        plain.fill(0);
        throw new Error("missing message identifier");
      }
      if (this.#closed) {
        plain.fill(0);
        this.requireOpen();
      }
      if (kind === "file-header" && plain.length !== 96) {
        plain.fill(0);
        throw new Error("Invalid confirmed file header");
      }
      slot.keys.namedRoot.fill(0);
      this.#receive = null;
      this.#nextReceive++;
      return { messageId: plain.slice(0, 64), plaintext: plain.subarray(64) };
    });
  }
  get needsNamedOffer() {
    return this.#named && !this.#receive && !this.#closed;
  }
  retireNamed(epoch: bigint) {
    this.#requireNamed();
    this.requireOpen();
    return this.#control(RETIRE_NAMED, epoch, new Uint8Array());
  }
  async takeNamedSend(signal?: AbortSignal): Promise<PqMessageKeyContext> {
    this.#requireNamed();
    for (;;) {
      const next = await this.#mutex.runExclusive(async () => {
        this.requireOpen();
        signal?.throwIfAborted();
        if (!this.#send?.ready) return { wait: this.#wake.promise };
        const { namedRoot, transcript } = this.#send.keys;
        const context = {
          rootKey: namedRoot,
          binding: transcript.slice(0, 32),
          epoch: this.#nextSend++,
          rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
        };
        this.#send = null;
        return { context };
      });
      if (next.context) return next.context;
      await waitWithTransferAbort(next.wait!, signal);
    }
  }
  namedReceive(epoch: bigint): PqMessageKeyContext | null {
    this.#requireNamed();
    if (this.#closed || !this.#receive?.keys || epoch !== this.#nextReceive)
      return null;
    const { namedRoot, transcript } = this.#receive.keys;
    return {
      rootKey: namedRoot,
      binding: transcript.subarray(0, 32),
      epoch,
      rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
    };
  }
  commitNamedReceive(epoch: bigint) {
    this.#requireNamed();
    if (!this.#receive?.keys || epoch !== this.#nextReceive)
      throw Error("Named message exchange was replaced");
    this.#receive.keys.namedRoot.fill(0);
    this.#receive = null;
    this.#nextReceive++;
  }
  async destroy() {
    this.#closed = true;
    this.#releaseWorker();
    this.#notify();
    await this.#mutex.runExclusive(async () => {
      for (const pair of this.#receive?.pairs ?? []) pair.destroy();
      this.#send?.keys.namedRoot.fill(0);
      this.#receive?.keys?.namedRoot.fill(0);
      this.#receive = null;
      this.#send = null;
    });
  }
}

/** Internal constructor. Only the authenticated handshake supplies the exporter. */
export const openConfirmedMessageChannel = async (
  module: LibCrypto,
  exporter: Uint8Array,
  initiator: boolean,
  policy: ConfirmedMessagePolicy,
): Promise<ConfirmedMessageChannel> => {
  if (policy.suite !== "mlkem1024-hqc5-v510-v1")
    throw new Error("unsupported certified message suite");
  const room = exact(policy.roomAnchor, "room anchor", 64),
    certificate = exact(policy.policyDigest, "room policy", 64);
  const local = exact(policy.localMember, "local membership", 64),
    remote = exact(policy.remoteMember, "remote membership", 64);
  if (equal(local, remote))
    throw new Error("message exchange requires two distinct members");
  const suite = policy.suite,
    epoch = u64(policy.epoch);
  const context = await sha512(
    concatBytes(
      VERSION,
      room,
      epoch,
      certificate,
      initiator ? local : remote,
      initiator ? remote : local,
      text(suite),
    ),
  );
  const out = concatBytes(context, Uint8Array.of(initiator ? 1 : 2)),
    inc = concatBytes(context, Uint8Array.of(initiator ? 2 : 1));
  const keys = await hkdfSha512Expand(
    exporter,
    concatBytes(VERSION, text("/pair-control"), context),
    128,
  );
  try {
    const first = await importAes(keys.subarray(0, 32)),
      second = await importAes(keys.subarray(32, 64));
    const firstRoom = await importAes(keys.subarray(64, 96)),
      secondRoom = await importAes(keys.subarray(96, 128));
    return new MessageChannel(
      initiator ? first : second,
      initiator ? second : first,
      initiator ? firstRoom : secondRoom,
      initiator ? secondRoom : firstRoom,
      out,
      inc,
      module,
      await acquireMessageHqc(module),
    );
  } finally {
    keys.fill(0);
  }
};

/** Named transport owns this driver for a single authenticated edge generation.
 * Received epoch bindings survive only while their corresponding chunk-cache
 * entry is live. A second transfer cannot borrow a confirmed file's epoch. */
export async function createNamedMessageExchanges(
  module: LibCrypto,
  exporter: Uint8Array,
  initiator: boolean,
  policy: ConfirmedMessagePolicy,
) {
  const edge = (await openConfirmedMessageChannel(
    module,
    exporter,
    initiator,
    policy,
  )) as MessageChannel;
  edge.enableNamed(namedTransport);
  const received = new Map<
    string,
    { epoch: bigint; root: Uint8Array; binding: Uint8Array }
  >();
  let send: ((wire: Uint8Array) => void) | undefined;
  let closed = false;
  const earlyReplies: Uint8Array[] = [];
  const deliver = (packet: Uint8Array) => {
    if (closed) return;
    if (send) send(packet);
    else if (earlyReplies.length < 2) earlyReplies.push(packet);
  };
  const prepare = async () => deliver(await edge.prepare());
  return {
    async start(transmit: (wire: Uint8Array) => void) {
      send = transmit;
      for (const reply of earlyReplies.splice(0)) deliver(reply);
      await prepare();
    },
    async accept(wire: Uint8Array) {
      const reply = await edge.acceptControl(wire);
      if (reply) deliver(reply);
      else if (edge.needsNamedOffer) await prepare();
    },
    takeSend: async (signal?: AbortSignal) => {
      const context = await edge.takeNamedSend(signal);
      let retired = false;
      return {
        ...context,
        abandon: () => {
          if (retired || closed) return;
          retired = true;
          void edge
            .retireNamed(context.epoch)
            .then(deliver)
            .catch(() => {});
        },
      };
    },
    resolve(
      epoch: bigint,
      cacheKey: string,
      root: Uint8Array,
      cached: boolean,
    ): PqMessageKeyContext | null {
      if (closed) return null;
      const used = received.get(cacheKey);
      if (used)
        return cached && epoch === used.epoch && equal(root, used.root)
          ? {
              epoch,
              binding: used.binding,
              rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
              rootKey: new Uint8Array(32),
            }
          : null;
      if (cached) return null;
      return edge.namedReceive(epoch);
    },
    commit(epoch: bigint, cacheKey: string, root: Uint8Array) {
      const current = edge.namedReceive(epoch);
      if (!current) throw Error("Missing named message exchange");
      received.set(cacheKey, {
        epoch,
        root: root.slice(),
        binding: current.binding.slice(),
      });
      edge.commitNamedReceive(epoch);
      if (!closed)
        void prepare().catch(() => {
          /* An interrupted edge requires fresh authentication. */
        });
    },
    forget(cacheKey: string) {
      received.delete(cacheKey);
    },
    destroy() {
      closed = true;
      send = undefined;
      received.clear();
      void edge.destroy();
    },
  };
}
export type NamedMessageExchanges = Awaited<
  ReturnType<typeof createNamedMessageExchanges>
>;

export interface ConfirmedFileSender {
  header: Uint8Array;
  /** Call once per padded write, in ascending order. Retain the encrypted
   * result for retransmission until the recipient acknowledges this write. */
  sealWrite(index: number, write: Uint8Array): Promise<Uint8Array>;
  destroy(): void;
}
export interface ConfirmedFileReceiver {
  messageId: Uint8Array;
  openWrite(
    index: number,
    packet: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
  destroy(): void;
}
export const CONFIRMED_FILE_WRITE_OVERHEAD = 28;
const fileDomain = text("p2party/confirmed-message/file-write/v1");
const fileAad = (id: Uint8Array, index: number) => {
  if (!Number.isSafeInteger(index) || index < 0 || index > 0xffffffff)
    throw new RangeError("Invalid confirmed file write index");
  return concatBytes(fileDomain, id, u64(BigInt(index)));
};
function fileChannel(channel: ConfirmedMessageChannel): MessageChannel {
  if (!(channel instanceof MessageChannel))
    throw Error("Expected an authenticated confirmed message channel");
  channel.requireOpen();
  return channel;
}
function fileKeyHandle(channel: MessageChannel, initial: CryptoKey) {
  let key: CryptoKey | null = initial;
  return {
    active() {
      channel.requireOpen();
      if (!key) throw Error("Confirmed file closed");
      return key;
    },
    destroy() {
      key = null;
    },
  };
}

/** A file is one logical message for each recipient. A fresh key for that
 * recipient encrypts all its writes. The header uses a separate AEAD domain
 * and consumes exactly one freshly confirmed exchange. */
export async function createConfirmedFileSender(
  channel: ConfirmedMessageChannel,
  messageId: Uint8Array,
): Promise<ConfirmedFileSender> {
  const edge = fileChannel(channel);
  const id = exact(messageId, "message identifier", 64);
  const secret = new Uint8Array(32);
  fillRandomBytesInto(secret);
  try {
    const key = fileKeyHandle(edge, await importAes(secret));
    const header = await edge.sealMessage("file-header", id, secret);
    let next = 0;
    return {
      header,
      async sealWrite(index, write) {
        const aes = key.active();
        const aad = fileAad(id, index);
        if (index !== next)
          throw Error("Expected the next confirmed file write");
        const plain = snapshotByteInput(write, "padded file write", {
          maximumLength: MAX_ROOM_FILE_WRITE,
        });
        if (!plain.length) throw Error("Empty confirmed file write");
        next++;
        try {
          const packet = await aesSeal(aes, aad, plain);
          key.active();
          return packet;
        } finally {
          plain.fill(0);
        }
      },
      destroy: key.destroy,
    };
  } finally {
    secret.fill(0);
  }
}

export async function openConfirmedFileReceiver(
  channel: ConfirmedMessageChannel,
  header: Uint8Array,
): Promise<ConfirmedFileReceiver> {
  const edge = fileChannel(channel);
  const { messageId, plaintext } = await edge.openMessage(
    "file-header",
    header,
  );
  try {
    const key = fileKeyHandle(edge, await importAes(plaintext));
    const id = messageId.slice();
    return {
      messageId,
      async openWrite(index, packet) {
        const aes = key.active();
        const aad = fileAad(id, index);
        const wire = snapshotByteInput(packet, "encrypted file write", {
          maximumLength: MAX_ROOM_FILE_WRITE + CONFIRMED_FILE_WRITE_OVERHEAD,
        });
        if (wire.length <= CONFIRMED_FILE_WRITE_OVERHEAD)
          throw Error("Empty confirmed file write");
        const plain = await aesOpen(aes, aad, wire);
        try {
          key.active();
          return plain;
        } catch (error) {
          plain.fill(0);
          throw error;
        }
      },
      destroy: key.destroy,
    };
  } finally {
    plaintext.fill(0);
  }
}
