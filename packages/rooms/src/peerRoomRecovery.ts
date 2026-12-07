import type { P2PartySession } from "@p2party/session";
import { randomBytes } from "@p2party/crypto";
import type { VolunteerDescription } from "./volunteerChannels";

type Probe =
  | { t: "find"; token: string }
  | { t: "found"; token: string; challenge: string };
type Description = {
  t: "offer" | "answer";
  token: string;
  lookup: boolean;
  challenge: string;
  sdp: VolunteerDescription;
};
type Signal = Probe | Description;
type BusMessage = {
  t: "find-path" | "available" | "send" | "receive";
  from: string;
  to?: string;
  scope?: string;
  allowRelay?: boolean;
  bytes?: Uint8Array<ArrayBuffer>;
};
export type PeerRecoveryHandlers = {
  eligible: () => boolean;
  carrier: () => Promise<"direct" | "relay" | undefined>;
  preferOffer: boolean;
  connecting?: () => boolean;
  offer: (token: string, lookup: boolean) => Promise<VolunteerDescription>;
  answer: (
    token: string,
    sdp: VolunteerDescription,
    lookup: boolean,
  ) => Promise<VolunteerDescription>;
  accept: (token: string, sdp: VolunteerDescription) => Promise<void>;
};
export type OpenPeerRecovery = (
  handlers: PeerRecoveryHandlers,
) => Promise<PeerRoomRecovery>;
const uuid = () => crypto.randomUUID();
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const maxBytes = 32 * 1024;
const roomBus = "p2party/room/peer-ice/v1";
const probeBytes = 160;
const validId = (id: unknown): id is string =>
  typeof id === "string" && /^[a-f0-9-]{36}$/u.test(id);

/** Private ICE recovery between two previously authenticated seats. An
 * existing peer connection may carry a small opaque probe. Only the two
 * holders of the original session keys can open it. Fresh descriptions
 * travel only after the other endpoint proves it holds that session key.
 * Each room still authenticates its own new direct WebRTC connection. */
export class PeerRoomRecovery {
  private readonly id = uuid();
  private readonly channel: RTCDataChannel;
  private readonly bus?: BroadcastChannel;
  private readonly lifetime = new AbortController();
  private trying?: {
    token: string;
    lookup: boolean;
    allowRelay: boolean;
    until: number;
    via?: string;
    challenge?: string;
  };
  private answered?: {
    token: string;
    via: string;
    until: number;
    challenge: string;
    used?: boolean;
  };
  private receivedAt = 0;
  private received = 0;
  private closed = false;
  private buffered = 0;
  private constructor(
    pc: RTCPeerConnection,
    private readonly scope: string,
    private readonly sendKey: CryptoKey,
    private readonly receiveKey: CryptoKey,
    private readonly h: PeerRecoveryHandlers,
  ) {
    this.channel = pc.createDataChannel("p2party-room-peer-ice-v1", {
      negotiated: true,
      id: 6,
      ordered: true,
    });
    this.channel.binaryType = "arraybuffer";
    this.channel.onmessage = ({ data }) => {
      if (
        !(data instanceof ArrayBuffer) ||
        !data.byteLength ||
        data.byteLength > maxBytes
      )
        return;
      if (Date.now() - this.receivedAt > 10_000) {
        this.receivedAt = Date.now();
        this.received = 0;
      }
      if (++this.received > 24) return;
      void this.incoming(new Uint8Array(data)).catch(() => {});
    };
    if (typeof BroadcastChannel !== "undefined") {
      this.bus = new BroadcastChannel(roomBus);
      this.bus.onmessage = ({ data }) => {
        void this.local(data).catch(() => {});
      };
    }
  }
  static async create(
    pc: RTCPeerConnection,
    session: Pick<P2PartySession, "exportSecret">,
    offerer: boolean,
    scope: string,
    handlers: PeerRecoveryHandlers,
  ) {
    const key = async (direction: string, usage: KeyUsage) => {
      const bytes = await session.exportSecret(roomBus + "/" + direction);
      try {
        return await crypto.subtle.importKey(
          "raw",
          Uint8Array.from(bytes.subarray(0, 32)),
          "AES-GCM",
          false,
          [usage],
        );
      } finally {
        bytes.fill(0);
      }
    };
    const [tx, rx] = await Promise.all([
      key(offerer ? "offerer" : "answerer", "encrypt"),
      key(offerer ? "answerer" : "offerer", "decrypt"),
    ]);
    return new PeerRoomRecovery(pc, scope, tx, rx, handlers);
  }
  /** The SCTP stream may outlive the room's application data channel. */
  get available() {
    return !this.closed && this.channel.readyState === "open";
  }
  get signal() {
    return this.lifetime.signal;
  }
  async search(lookup: boolean, allowRelay = false) {
    if (this.closed || !this.h.eligible()) return;
    if (this.h.connecting?.()) return;
    if (
      this.trying?.via &&
      this.trying.lookup === lookup &&
      this.trying.until > Date.now()
    )
      return;
    if (
      !this.h.preferOffer &&
      this.answered?.used &&
      this.answered.until > Date.now()
    )
      return;
    const token = uuid();
    this.trying = { token, lookup, allowRelay, until: Date.now() + 10_000 };
    if (await this.canCarry(allowRelay))
      await this.send(this.id, { t: "find", token });
    this.post({ t: "find-path", from: this.id, scope: this.scope, allowRelay });
  }
  private post(message: BusMessage) {
    if (!this.closed) this.bus?.postMessage(message);
  }
  private async canCarry(allowRelay: boolean) {
    if (!this.available || !this.h.eligible()) return false;
    const path = await this.h.carrier();
    return path === "direct" || (allowRelay && path === "relay");
  }
  private async wire(bytes: Uint8Array<ArrayBuffer>, allowRelay: boolean) {
    if (
      this.available &&
      this.channel.bufferedAmount < maxBytes &&
      (await this.canCarry(allowRelay)) &&
      this.available
    )
      this.channel.send(bytes);
  }
  private async local(message: BusMessage) {
    if (this.closed || !message || !validId(message.from)) return;
    if (
      message.t === "find-path" &&
      message.scope !== this.scope &&
      (await this.canCarry(message.allowRelay === true))
    ) {
      this.post({ t: "available", from: this.id, to: message.from });
    } else if (message.t === "available" && message.to === this.id) {
      const search = this.trying;
      if (search && !search.via && search.until > Date.now())
        await this.send(message.from, { t: "find", token: search.token });
    } else if (
      message.t === "send" &&
      message.to === this.id &&
      message.bytes instanceof Uint8Array &&
      message.bytes.length <= maxBytes
    ) {
      await this.wire(message.bytes, message.allowRelay === true);
    } else if (
      message.t === "receive" &&
      message.scope !== this.scope &&
      message.bytes instanceof Uint8Array
    ) {
      await this.open(message.from, message.bytes);
    }
  }
  private async incoming(bytes: Uint8Array<ArrayBuffer>) {
    if (!(await this.canCarry(true))) return;
    await this.open(this.id, bytes);
    this.post({ t: "receive", from: this.id, scope: this.scope, bytes });
  }
  private async send(via: string, signal: Signal) {
    const body = encoder.encode(JSON.stringify(signal));
    if (body.length + 30 > maxBytes) return;
    const plain = new Uint8Array(
      signal.t === "find" || signal.t === "found"
        ? probeBytes
        : body.length + 2,
    );
    new DataView(plain.buffer).setUint16(0, body.length);
    plain.set(body, 2);
    const iv = Uint8Array.from(randomBytes(12));
    const cipher = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      this.sendKey,
      plain,
    );
    const bytes = new Uint8Array(12 + cipher.byteLength);
    bytes.set(iv);
    bytes.set(new Uint8Array(cipher), 12);
    // A reply goes back along the authenticated probe's surviving route.
    const allowRelay =
      signal.t === "find" || signal.t === "offer"
        ? !!this.trying?.allowRelay
        : true;
    if (via === this.id) await this.wire(bytes, allowRelay);
    else this.post({ t: "send", from: this.id, to: via, bytes, allowRelay });
  }
  private async open(via: string, bytes: Uint8Array<ArrayBuffer>) {
    if (
      this.closed ||
      this.buffered >= 8 ||
      bytes.length < 30 ||
      bytes.length > maxBytes ||
      !this.h.eligible()
    )
      return;
    this.buffered++;
    try {
      let plain: ArrayBuffer;
      try {
        plain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: bytes.subarray(0, 12) },
          this.receiveKey,
          bytes.subarray(12),
        );
      } catch {
        return;
      }
      const size = new DataView(plain).getUint16(0);
      if (!size || size > plain.byteLength - 2) return;
      const frame = JSON.parse(
        decoder.decode(new Uint8Array(plain, 2, size)),
      ) as Signal;
      if (!validId(frame?.token) || this.closed || !this.h.eligible()) return;
      const now = Date.now(),
        search = this.trying,
        reply = this.answered;
      if (frame.t === "find") {
        if (plain.byteLength !== probeBytes) return;
        // Bound unsolicited work. Multiple surviving paths can deliver the
        // same probe; whichever the initiating peer chooses carries the SDP.
        if (!reply || reply.token !== frame.token || reply.until <= now)
          this.answered = {
            via,
            token: frame.token,
            until: now + 10_000,
            challenge: uuid(),
          };
        await this.send(via, {
          t: "found",
          token: frame.token,
          challenge: this.answered!.challenge,
        });
      } else if (
        frame.t === "found" &&
        search?.token === frame.token &&
        search.until > now &&
        !search.via
      ) {
        if (plain.byteLength !== probeBytes || !validId(frame.challenge))
          return;
        search.via = via;
        search.challenge = frame.challenge;
        await this.send(via, {
          t: "offer",
          token: frame.token,
          lookup: search.lookup,
          challenge: frame.challenge,
          sdp: await this.h.offer(frame.token, search.lookup),
        });
      } else if (
        frame.t === "offer" &&
        reply?.token === frame.token &&
        reply.until > now &&
        reply.challenge === frame.challenge &&
        !reply.used &&
        typeof frame.lookup === "boolean" &&
        frame.sdp?.type === "offer"
      ) {
        if (this.h.preferOffer && search?.via && search.until > now) return;
        this.trying = undefined;
        reply.used = true;
        await this.send(via, {
          t: "answer",
          token: frame.token,
          lookup: frame.lookup,
          challenge: frame.challenge,
          sdp: await this.h.answer(frame.token, frame.sdp, frame.lookup),
        });
      } else if (
        frame.t === "answer" &&
        search?.token === frame.token &&
        search.via === via &&
        search.challenge === frame.challenge &&
        search.until > now &&
        frame.sdp?.type === "answer"
      ) {
        this.trying = undefined;
        await this.h.accept(frame.token, frame.sdp);
      }
    } finally {
      this.buffered--;
    }
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.lifetime.abort();
    this.bus?.close();
    this.channel.close();
    this.trying = undefined;
    this.answered = undefined;
  }
}
