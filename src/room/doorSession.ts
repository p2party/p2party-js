/**
 * The PIN session between an arrival and a door holder (spec section 3.2),
 * carried in `doorFrame`s through the signaling server.
 *
 * - Session: `createSession` from p2party/session, `mode: "pin"` with the
 *   PIN key the words derive, `pqMode: "hybrid-mlkem1024"`. The arrival is
 *   the initiator. CPace inside the 3DH + ML-KEM-1024 handshake: a guess of
 *   the PIN that is wrong fails key confirmation, and the holder ends the
 *   knock as `refused`.
 * - Binding: `channelId = "p2party/door/v1\0" ‖ origin ‖ "\0" ‖ locator ‖
 *   knockId`, all as UTF-8 text (the knock id in its base64url form). Each
 *   fingerprint is the first 32 bytes of SHA-512 of that side's signaling
 *   key, the Ed25519 key its socket logged in with.
 * - The two ends first exchange their signaling key and a fresh session
 *   identity key in the clear. Both are bound into the handshake, so a server
 *   that swaps them breaks it.
 * - After the handshake every frame is a session message: uniform 65,490-byte
 *   cells, split into door frames of at most 16 KiB. The server sees their
 *   count and timing, never their content.
 */
import type { P2PartySession } from "../session";
import {
  DOOR_FRAME_BYTES,
  DoorKnockEnded,
  type DoorKnock,
} from "./doorSignaling";

export const DOOR_SUITE = "p2party/door/v1/cpace-ristretto255-3dh-mlkem1024";

/** A door record would not fit in what is left of the knock's budget. It
 * is refused before any of its frames leaves. */
export class DoorBudgetExceeded extends Error {
  constructor() {
    super("The door session has no room for this record.");
    this.name = "DoorBudgetExceeded";
  }
}

/** The PIN handshake failed on this end: a wrong PIN, or a tampered frame. */
export class DoorHandshakeFailed extends Error {
  constructor(cause?: unknown) {
    super("The PIN did not match.", { cause });
    this.name = "DoorHandshakeFailed";
  }
}

const INTRO = 1,
  HANDSHAKE = 2,
  MESSAGE = 3;
const PIECE = DOOR_FRAME_BYTES - 2;
/** A door record is small; anything above this is refused. */
const MAX_RECORD = 200 * 1024;
const utf8 = new TextEncoder();
const text = new TextDecoder("utf-8", { fatal: true });

type SessionSdk = Pick<
  typeof import("../session"),
  "createSession" | "generateSessionIdentity" | "WIRE_CHUNK_FRAME_LEN"
>;

/** Records over a knock: a kind byte, a continuation flag, then a piece. */
class DoorPipe {
  constructor(
    private readonly knock: DoorKnock,
    private readonly signal: AbortSignal,
  ) {}
  /** Frames and bytes a record of `length` takes on the knock. */
  static cost(length: number) {
    const frames = Math.ceil(length / PIECE);
    return { frames, bytes: length + 2 * frames };
  }
  /** Whether a record of `length`, and then `reserve` more, still fit. */
  fits(length: number, reserve = 0) {
    const one = DoorPipe.cost(length),
      more = DoorPipe.cost(reserve);
    const { frames, bytes } = this.knock.budget;
    return (
      one.frames + (reserve ? more.frames : 0) <= frames &&
      one.bytes + (reserve ? more.bytes : 0) <= bytes
    );
  }
  send(kind: number, bytes: Uint8Array) {
    if (!bytes.length) throw Error("Empty door record.");
    if (!this.fits(bytes.length)) throw new DoorBudgetExceeded();
    for (let offset = 0; offset < bytes.length; offset += PIECE) {
      const piece = bytes.subarray(offset, offset + PIECE);
      const frame = new Uint8Array(piece.length + 2);
      frame[0] = kind;
      frame[1] = offset + PIECE < bytes.length ? 1 : 0;
      frame.set(piece, 2);
      this.knock.send(frame);
    }
  }
  async receive(kind: number): Promise<Uint8Array<ArrayBuffer>> {
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const frame = await this.knock.recv(this.signal);
      if (frame.length < 3 || frame[0] !== kind || frame[1] > 1)
        throw Error("Unexpected door record.");
      total += frame.length - 2;
      if (total > MAX_RECORD) throw Error("Oversized door record.");
      parts.push(frame.subarray(2));
      if (frame[1] === 0) break;
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const part of parts) {
      out.set(part, at);
      at += part.length;
    }
    return out;
  }
}

const sha512 = async (...parts: Uint8Array[]) => {
  const length = parts.reduce((n, p) => n + p.length, 0);
  const input = new Uint8Array(length);
  let at = 0;
  for (const part of parts) {
    input.set(part, at);
    at += part.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-512", input));
};

/** The `channelId` of a door session. */
export const doorChannelId = (
  origin: string,
  locator: string,
  knockId: string,
) => utf8.encode(`p2party/door/v1\0${origin}\0${locator}${knockId}`);

export type DoorSessionOptions = {
  sdk: SessionSdk;
  wasmBinary?: ArrayBuffer | Uint8Array;
  /** The door's origin: the signaling instance's HTTPS origin. */
  origin: string;
  /** The PIN key the words derive. */
  pin: Uint8Array;
  /** This end's signaling login key (raw Ed25519, 32 bytes). */
  signalingKey: Uint8Array;
  signal?: AbortSignal;
};

/** An authenticated PIN session over one knock. */
export type DoorChannel = {
  /** SHA-512 binding of this session that a holder's `hello` signs. */
  readonly binding: Uint8Array<ArrayBuffer>;
  /** Send one message; with `reserveCells`, only if that many one-cell
   * messages still fit after it. Rejects with DoorBudgetExceeded, before
   * anything is sent, when it does not fit. */
  send(message: unknown, reserveCells?: number): Promise<void>;
  receive(): Promise<Record<string, unknown>>;
  destroy(): Promise<void>;
};

/**
 * Run the PIN session on a knock. Rejects when the handshake fails: a wrong
 * PIN, a broken frame or the knock ending. The holder ends the knock as
 * `refused` itself; see {@link holdDoorSession}.
 */
export async function openDoorSession(
  knock: DoorKnock,
  options: DoorSessionOptions,
): Promise<DoorChannel> {
  const signal = AbortSignal.any([
    ...(options.signal ? [options.signal] : []),
    // The server ends a knock after 60 s; the handshake must finish well
    // before that.
    AbortSignal.timeout(30_000),
  ]);
  const pipe = new DoorPipe(knock, signal);
  const arrival = knock.role === "arrival";
  const identity = await options.sdk.generateSessionIdentity({
    ...(options.wasmBinary && { wasmBinary: options.wasmBinary }),
  });
  let session: P2PartySession | undefined;
  try {
    if (options.signalingKey.length !== 32)
      throw Error("A signaling key is 32 bytes.");
    const intro = new Uint8Array(64);
    intro.set(options.signalingKey);
    intro.set(identity.ed25519PublicKey, 32);
    pipe.send(INTRO, intro);
    const theirs = await pipe.receive(INTRO);
    if (theirs.length !== 64) throw Error("Invalid door introduction.");
    const peerSignaling = theirs.subarray(0, 32);
    const peerIdentity = theirs.subarray(32);
    const channelId = doorChannelId(
      options.origin,
      knock.locator,
      knock.knockId,
    );
    const [local, remote] = await Promise.all([
      sha512(options.signalingKey),
      sha512(peerSignaling),
    ]);
    session = await options.sdk.createSession({
      role: arrival ? "initiator" : "responder",
      identity,
      peerIdentityEd25519PublicKey: peerIdentity,
      channel: {
        channelId,
        localFingerprint: local.subarray(0, 32),
        remoteFingerprint: remote.subarray(0, 32),
      },
      transport: {
        send: (bytes) => pipe.send(HANDSHAKE, bytes),
        recv: () => pipe.receive(HANDSHAKE),
      },
      mode: "pin",
      pin: options.pin,
      pqMode: "hybrid-mlkem1024",
      ...(options.wasmBinary && { crypto: { wasmBinary: options.wasmBinary } }),
    });
    const arrivalKey = arrival ? identity.ed25519PublicKey : peerIdentity;
    const holderKey = arrival ? peerIdentity : identity.ed25519PublicKey;
    const binding = await sha512(
      utf8.encode("p2party/door-hello/v1\0"),
      channelId,
      arrivalKey,
      holderKey,
    );
    const live = session;
    const frameLength = options.sdk.WIRE_CHUNK_FRAME_LEN;
    return {
      binding,
      async send(message, reserveCells = 0) {
        const sealed = await live.encrypt(utf8.encode(JSON.stringify(message)));
        const length = 64 + sealed.frames.length * frameLength;
        if (
          !pipe.fits(length, reserveCells ? 64 + reserveCells * frameLength : 0)
        )
          throw new DoorBudgetExceeded();
        const record = new Uint8Array(length);
        record.set(sealed.root);
        sealed.frames.forEach((frame, i) =>
          record.set(frame, 64 + i * frameLength),
        );
        pipe.send(MESSAGE, record);
      },
      async receive() {
        const record = await pipe.receive(MESSAGE);
        if (record.length <= 64 || (record.length - 64) % frameLength)
          throw Error("Invalid door message.");
        const frames: Uint8Array[] = [];
        for (let at = 64; at < record.length; at += frameLength)
          frames.push(record.subarray(at, at + frameLength));
        const plain = await live.decrypt({
          protocolVersion: 4,
          root: record.subarray(0, 64),
          frames,
        });
        const value: unknown = JSON.parse(text.decode(plain));
        if (!value || typeof value !== "object" || Array.isArray(value))
          throw Error("Invalid door message.");
        return value as Record<string, unknown>;
      },
      destroy: () => live.destroy(),
    };
  } catch (error) {
    await session?.destroy().catch(() => {});
    if (error instanceof DoorKnockEnded) throw error;
    if (knock.isOpen && arrival) knock.end("gone");
    throw new DoorHandshakeFailed(error);
  } finally {
    identity.ed25519SecretKey.fill(0);
    identity.x25519SecretKey.fill(0);
  }
}

/**
 * The holder's online-guess limit (spec section 3.3): at most 30 attempts
 * per five minutes for one door, then `busy` until the window ends, and at
 * most two knocks in flight at once. Arrival keys are fresh at every knock,
 * so a per-identity backoff would not apply.
 *
 * An attempt reserves its place in the window before any handshake work, so
 * concurrent knocks cannot all pass a check made before any is counted. Only
 * a confirmed PIN gives the place back.
 */
export class DoorRefusals {
  private readonly times: number[] = [];
  private flying = 0;
  constructor(
    private readonly limit = 30,
    private readonly windowMs = 5 * 60_000,
    private readonly now: () => number = Date.now,
    private readonly inFlight = 2,
  ) {}
  private trim() {
    const since = this.now() - this.windowMs;
    while (this.times.length && this.times[0] <= since) this.times.shift();
  }
  get busy() {
    this.trim();
    return this.times.length >= this.limit || this.flying >= this.inFlight;
  }
  /** Take a place for one attempt, or false when the door is busy. */
  reserve(): number | false {
    this.trim();
    if (this.times.length >= this.limit || this.flying >= this.inFlight)
      return false;
    const at = this.now();
    this.times.push(at);
    this.flying++;
    return at;
  }
  /** The attempt ended: its place stays counted unless its PIN was confirmed. */
  settle(at: number, confirmed: boolean) {
    this.flying = Math.max(0, this.flying - 1);
    if (!confirmed) return;
    const index = this.times.indexOf(at);
    if (index >= 0) this.times.splice(index, 1);
  }
}

/**
 * The holder's side of a knock: turn it away as `busy` when the door's
 * window is full or two knocks are already in flight, run the PIN session,
 * and end the knock as `refused` when it did not confirm. Resolves to the
 * channel, or undefined when the knock was turned away.
 *
 * Every attempt counts against the window from before its handshake until
 * key confirmation succeeds, whoever ended the knock: an arrival that
 * abandons the handshake uses up a guess like a wrong PIN does.
 */
export async function holdDoorSession(
  knock: DoorKnock,
  options: DoorSessionOptions & { refusals: DoorRefusals },
): Promise<DoorChannel | undefined> {
  const place = options.refusals.reserve();
  if (place === false) {
    knock.end("busy");
    return undefined;
  }
  let confirmed = false;
  try {
    const channel = await openDoorSession(knock, options);
    confirmed = true;
    knock.accept();
    return channel;
  } catch {
    return undefined;
  } finally {
    options.refusals.settle(place, confirmed);
    if (!confirmed && knock.isOpen) knock.end("refused");
  }
}
