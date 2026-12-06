/**
 * Signaling protocol 8: the words-and-PIN door of a one room
 * (research/plans/2026-12-02/08-one-room-spec.md, section 2.2), as
 * p2party-server implements it (src/door/protocol.ts).
 *
 * A door holder logs in on `/ws` with a fresh Ed25519 key and
 * registers the room's locator with `doorOpen`, proving its door key. An
 * arrival that typed the words logs in the same way and knocks. The server
 * relays opaque `doorFrame`s between the two sockets until one end sends
 * `doorEnd`; it never sees a member list, and nothing it relays is readable
 * to it once the PIN session is up (doorSession.ts).
 *
 * Every frame is JSON with `protocolVersion: 8`, except `pong`. Byte fields are
 * unpadded base64url, and the locator is 128 lowercase hex.
 *
 * A socket that holds a door, or whose knock the holder accepted, may also
 * ask the server for a capped relay grant ({@link DoorSignaling.relay}),
 * with the frames every signaling socket uses for that.
 */
import {
  createSignalingRelayIssuer,
  handleRelayReply,
  type RelayIssuer,
  type RelayReply,
} from "@p2party/net";
import { DOOR_PROTOCOL_VERSION } from "@p2party/protocol";
import type { RoomStepCode } from "./connectionProblems";
export { DOOR_PROTOCOL_VERSION };
/** Bytes one doorFrame may carry, decoded. */
export const DOOR_FRAME_BYTES = 16 * 1024;
/** Frames, and bytes, each end may send on one knock. */
export const DOOR_FRAMES_PER_DIRECTION = 64;
export const DOOR_BYTES_PER_DIRECTION = 256 * 1024;
/** A knock lasts at most this long on the server. */
export const DOOR_KNOCK_MS = 60_000;
/** How long a request on a door socket waits for its answer. A socket the
 * server is closing may never send one. */
export const DOOR_REQUEST_MS = 8000;

export type DoorEndReason = "done" | "refused" | "busy" | "gone";
export type DoorOpenOutcome =
  | { kind: "opened" }
  | { kind: "held"; doorKey: string }
  | { kind: "refused"; reason: string };

const utf8 = new TextEncoder();

/** The door's byte fields: base64url without padding (RFC 4648 section 5),
 * as `Uint8Array.prototype.toBase64(BASE64URL)` writes them. */
export const BASE64URL = { alphabet: "base64url", omitPadding: true } as const;
/**
 * Read a door byte field. The platform decodes; the field must be the
 * canonical spelling of what it decoded: no padding, no whitespace and no
 * stray bits, which `Uint8Array.fromBase64` alone would accept.
 */
export function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.fromBase64(value, { alphabet: "base64url" });
  if (bytes.toBase64(BASE64URL) !== value) throw Error("Invalid base64url.");
  return bytes;
}

export const isDoorLocator = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{128}$/u.test(value);
const isKnockId = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]{22}$/u.test(value);

/** An Ed25519 key pair held as WebCrypto keys, with its raw public key. */
export type DoorSigningKey = {
  publicKey: Uint8Array<ArrayBuffer>;
  privateKey: CryptoKey;
};

/** A fresh Ed25519 key, for a socket's login or for a door. */
export async function newDoorSigningKey(): Promise<DoorSigningKey> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  return {
    publicKey: new Uint8Array(
      await crypto.subtle.exportKey("raw", pair.publicKey),
    ),
    privateKey: pair.privateKey,
  };
}

/** The door key's secret as it travels to an eligible holder: its JWK seed. */
export async function exportDoorKey(key: DoorSigningKey): Promise<string> {
  const jwk = await crypto.subtle.exportKey("jwk", key.privateKey);
  if (typeof jwk.d !== "string") throw Error("The door key is not exportable.");
  return jwk.d;
}
export async function importDoorKey(
  publicKey: string,
  seed: string,
): Promise<DoorSigningKey> {
  const raw = fromBase64Url(publicKey);
  if (raw.length !== 32 || fromBase64Url(seed).length !== 32)
    throw Error("Invalid door key.");
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x: publicKey, d: seed, ext: true },
    { name: "Ed25519" },
    true,
    ["sign"],
  );
  return { publicKey: raw, privateKey };
}
export async function signDoor(
  key: DoorSigningKey,
  message: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      key.privateKey,
      Uint8Array.from(message),
    ),
  );
}
export async function verifyDoor(
  publicKey: string,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      fromBase64Url(publicKey),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      Uint8Array.from(signature),
      Uint8Array.from(message),
    );
  } catch {
    return false;
  }
}

/** What `doorOpen.proof` signs (server src/door/protocol.ts doorOpenProof). */
export const doorOpenProofBytes = (
  host: string,
  challengeId: string,
  locator: string,
  requestId: string,
) =>
  utf8.encode(
    `p2party/door-open/v1\0${host}\0${challengeId}\0${locator}\0${requestId}`,
  );

/** The signaling login proof (server src/utils/loginProof.ts). */
const loginProofBytes = (host: string, nonceHex: string) => {
  const prefix = utf8.encode(`p2party-signaling-auth-v2\0${host}\0`);
  const out = new Uint8Array(prefix.length + 32);
  out.set(prefix);
  out.set(Uint8Array.fromHex(nonceHex), prefix.length);
  return out;
};

/** The door socket for a signal-role URL. The server speaks protocol 8 on
 * every socket, so the URL carries no query. */
export function doorSocketUrl(signalUrl: string): string {
  const url = new URL(signalUrl);
  if (url.protocol !== "wss:" && url.protocol !== "ws:")
    throw Error("A signaling URL uses wss.");
  url.search = "";
  url.hash = "";
  return url.toString();
}

export class DoorClosedError extends Error {
  constructor(
    message: string,
    readonly code?: number,
  ) {
    super(message);
    this.name = "DoorClosedError";
  }
}
/** The knock ended before its session did. */
export class DoorKnockEnded extends Error {
  /** Why, as a page words it: a server that was busy is `busy`, and a knock
   * that ended without a reason is `interrupted`. */
  readonly code: Extract<
    RoomStepCode,
    "absent" | "refused" | "busy" | "done" | "interrupted"
  >;
  constructor(
    readonly reason: DoorEndReason | "absent" | "busy-server",
    readonly retryAfterSeconds?: number,
  ) {
    super(`p2party door knock ended: ${reason}`);
    this.name = "DoorKnockEnded";
    this.code =
      reason === "busy-server"
        ? "busy"
        : reason === "gone"
          ? "interrupted"
          : reason;
  }
}

type Frame = Record<string, unknown> & { type: string };
type Waiter<T> = {
  resolve: (value: T) => void;
  reject: (error: unknown) => void;
};

/**
 * One end of a knock: the arrival's or the holder's. Frames are numbered from
 * 0 in each direction; the server ends a knock that breaks the order or its
 * limits.
 */
export class DoorKnock {
  private seq = 0;
  private sentBytes = 0;
  private readonly queue: Uint8Array<ArrayBuffer>[] = [];
  private readonly waiters: Waiter<Uint8Array<ArrayBuffer>>[] = [];
  private finished?: DoorKnockEnded;
  private nextIn = 0;
  private readonly done: Promise<DoorKnockEnded>;
  private markDone!: (end: DoorKnockEnded) => void;
  /** Bytes received on this knock. */
  receivedBytes = 0;
  constructor(
    private readonly socket: DoorSignaling,
    readonly knockId: string,
    readonly locator: string,
    readonly role: "arrival" | "holder",
  ) {
    this.done = new Promise((resolve) => {
      this.markDone = resolve;
    });
  }
  get ended() {
    return this.done;
  }
  get isOpen() {
    return !this.finished;
  }
  /** Frames and bytes this end may still send. */
  get budget() {
    return {
      frames: DOOR_FRAMES_PER_DIRECTION - this.seq,
      bytes: DOOR_BYTES_PER_DIRECTION - this.sentBytes,
    };
  }
  send(data: Uint8Array) {
    if (this.finished) throw this.finished;
    if (!data.length || data.length > DOOR_FRAME_BYTES)
      throw Error("A door frame carries 1 to 16 KiB.");
    if (
      this.seq >= DOOR_FRAMES_PER_DIRECTION ||
      this.sentBytes + data.length > DOOR_BYTES_PER_DIRECTION
    )
      throw Error("The door session exceeded its frame budget.");
    this.socket.send({
      type: "doorFrame",
      protocolVersion: DOOR_PROTOCOL_VERSION,
      knockId: this.knockId,
      seq: this.seq++,
      data: data.toBase64(BASE64URL),
    });
    this.sentBytes += data.length;
  }
  recv(signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
    const next = this.queue.shift();
    if (next) return Promise.resolve(next);
    if (this.finished) return Promise.reject(this.finished);
    signal?.throwIfAborted();
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject };
      this.waiters.push(waiter);
      signal?.addEventListener(
        "abort",
        () => {
          const at = this.waiters.indexOf(waiter);
          if (at >= 0) this.waiters.splice(at, 1);
          reject(signal.reason);
        },
        { once: true },
      );
    });
  }
  /** The holder's acceptance once the PIN handshake confirmed its key: the
   * server then stops counting this knock as a guess against the arrival's
   * source, and lets the arrival draw on the door's relay grants. */
  accept() {
    if (this.finished || this.role !== "holder") return;
    this.socket.send({
      type: "doorAccept",
      protocolVersion: DOOR_PROTOCOL_VERSION,
      knockId: this.knockId,
    });
  }
  end(reason: DoorEndReason) {
    if (this.finished) return;
    this.socket.send({
      type: "doorEnd",
      protocolVersion: DOOR_PROTOCOL_VERSION,
      knockId: this.knockId,
      reason,
    });
    this.finish(new DoorKnockEnded(reason));
  }
  /** @internal */
  deliver(seq: unknown, data: unknown) {
    if (this.finished) return;
    if (seq !== this.nextIn || typeof data !== "string") {
      this.end("gone");
      return;
    }
    this.nextIn++;
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      bytes = fromBase64Url(data);
    } catch {
      this.end("gone");
      return;
    }
    this.receivedBytes += bytes.length;
    const waiter = this.waiters.shift();
    if (waiter) waiter.resolve(bytes);
    else this.queue.push(bytes);
  }
  /** @internal */
  finish(end: DoorKnockEnded) {
    if (this.finished) return;
    this.finished = end;
    this.socket.forget(this.knockId);
    for (const waiter of this.waiters.splice(0)) waiter.reject(end);
    this.markDone(end);
  }
}

export type DoorSignalingOptions = {
  signal?: AbortSignal;
  /** Give up on the login after this long (6 s, spec section 5). */
  timeoutMs?: number;
  /** For tests: open the WebSocket another way (Bun can set headers). */
  webSocket?: (url: string) => WebSocket;
  /** For tests: the public authority proofs bind when a socket is opened on
   * one worker's own port. Defaults to the URL's host. */
  authority?: string;
  /** How long a request waits for its answer ({@link DOOR_REQUEST_MS}). */
  requestMs?: number;
};

/**
 * One protocol-8 socket. A holder opens doors and answers knocks with
 * {@link onKnock}; an arrival knocks with {@link knock}. Every socket logs in
 * with its own fresh Ed25519 key, so two sockets of one browser are
 * unlinkable to the server.
 */
export class DoorSignaling {
  private readonly pending = new Map<string, Waiter<Frame>>();
  private readonly knocks = new Map<string, DoorKnock>();
  private knockHandler?: (knock: DoorKnock) => void;
  private replacedHandler?: (locator: string, doorKey?: string) => void;
  private closedError?: DoorClosedError;
  private readonly closedPromise: Promise<DoorClosedError>;
  private markClosed!: (error: DoorClosedError) => void;
  /** The authority every proof on this socket binds. */
  readonly host: string;
  peerId = "";
  challengeId = "";

  private constructor(
    private readonly ws: WebSocket,
    readonly url: string,
    private readonly login: DoorSigningKey,
    authority?: string,
    private readonly requestMs = DOOR_REQUEST_MS,
  ) {
    this.host = (authority ?? new URL(url).host).toLowerCase();
    this.closedPromise = new Promise((resolve) => {
      this.markClosed = resolve;
    });
  }

  /** Log in on a door socket. Resolves once the server accepted the proof. */
  static async connect(
    signalUrl: string,
    options: DoorSignalingOptions = {},
  ): Promise<DoorSignaling> {
    const url = doorSocketUrl(signalUrl);
    const login = await newDoorSigningKey();
    const ws = options.webSocket?.(url) ?? new WebSocket(url);
    const socket = new DoorSignaling(
      ws,
      url,
      login,
      options.authority,
      options.requestMs,
    );
    return socket.start(options);
  }

  private start(options: DoorSignalingOptions): Promise<this> {
    const { ws } = this;
    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (error: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", abort);
        try {
          ws.close();
        } catch {
          /* Already closed. */
        }
        reject(error);
      };
      const abort = () => fail(options.signal!.reason);
      const timer = setTimeout(
        () => fail(new DoorClosedError("The signaling server did not answer.")),
        options.timeoutMs ?? 6000,
      );
      options.signal?.addEventListener("abort", abort, { once: true });
      ws.onmessage = (event) => {
        let frame: Frame;
        try {
          frame = JSON.parse(String(event.data)) as Frame;
          if (!frame || typeof frame !== "object" || Array.isArray(frame))
            throw Error();
        } catch {
          ws.close(1003, "Malformed frame");
          return;
        }
        if (frame.type === "authChallenge") {
          if (
            frame.protocolVersion !== DOOR_PROTOCOL_VERSION ||
            typeof frame.challenge !== "string" ||
            !/^[0-9a-f]{64}$/u.test(frame.challenge)
          ) {
            fail(
              new DoorClosedError(
                "This signaling server does not speak protocol 8.",
              ),
            );
            return;
          }
          void crypto.subtle
            .sign(
              { name: "Ed25519" },
              this.login.privateKey,
              loginProofBytes(this.host, frame.challenge),
            )
            .then((signature) =>
              this.send({
                type: "challenge",
                publicKey: this.login.publicKey.toHex(),
                challenge: frame.challenge,
                signature: new Uint8Array(signature).toHex(),
                protocolVersion: DOOR_PROTOCOL_VERSION,
              }),
            )
            .catch(fail);
          return;
        }
        if (frame.type === "challenge" && !settled) {
          if (
            frame.protocolVersion !== DOOR_PROTOCOL_VERSION ||
            typeof frame.peerId !== "string" ||
            typeof frame.challengeId !== "string"
          ) {
            fail(new DoorClosedError("Unexpected login answer."));
            return;
          }
          this.peerId = frame.peerId;
          this.challengeId = frame.challengeId;
          settled = true;
          clearTimeout(timer);
          options.signal?.removeEventListener("abort", abort);
          resolve(this);
          return;
        }
        this.dispatch(frame);
      };
      ws.onclose = (event) => {
        const error = new DoorClosedError(
          event.reason || "The signaling connection closed.",
          event.code,
        );
        fail(error);
        this.closed(error);
      };
      ws.onerror = () => {};
    });
  }

  /** @internal */
  send(frame: object) {
    if (this.closedError) throw this.closedError;
    this.ws.send(JSON.stringify(frame));
  }
  /** @internal */
  forget(knockId: string) {
    this.knocks.delete(knockId);
  }

  private closed(error: DoorClosedError) {
    if (this.closedError) return;
    this.closedError = error;
    for (const waiter of this.pending.values()) waiter.reject(error);
    this.pending.clear();
    for (const knock of [...this.knocks.values()])
      knock.finish(new DoorKnockEnded("gone"));
    this.markClosed(error);
  }

  private dispatch(frame: Frame) {
    switch (frame.type) {
      case "ping":
        if (this.peerId) this.send({ type: "pong", fromPeerId: this.peerId });
        return;
      case "doorOpened":
      case "doorHeld":
      case "doorRefused":
      case "doorClosed": {
        const id = String(frame.requestId);
        const waiter = this.pending.get(id);
        if (!waiter) return;
        this.pending.delete(id);
        waiter.resolve(frame);
        return;
      }
      case "doorReplaced":
        // The new holder's door key, when the server names it: anything but
        // the room's certified key is a squatter (doorKeeper.ts).
        if (isDoorLocator(frame.locator))
          this.replacedHandler?.(
            frame.locator,
            typeof frame.doorKey === "string" ? frame.doorKey : undefined,
          );
        return;
      case "doorKnocked": {
        if (
          !isKnockId(frame.knockId) ||
          !isDoorLocator(frame.locator) ||
          this.knocks.has(frame.knockId)
        )
          return;
        const knock = new DoorKnock(
          this,
          frame.knockId,
          frame.locator,
          "holder",
        );
        this.knocks.set(knock.knockId, knock);
        if (this.knockHandler) this.knockHandler(knock);
        else knock.end("gone");
        return;
      }
      case "doorFrame":
        this.knocks.get(String(frame.knockId))?.deliver(frame.seq, frame.data);
        return;
      case "doorEnd": {
        const reason = frame.reason as DoorEndReason;
        this.knocks
          .get(String(frame.knockId))
          ?.finish(
            new DoorKnockEnded(
              ["done", "refused", "busy", "gone"].includes(reason)
                ? reason
                : "gone",
            ),
          );
        return;
      }
      case "relay-challenge":
      case "relay-grant":
      case "relay-return":
        handleRelayReply(this, frame as unknown as RelayReply);
        return;
      case "doorAbsent":
      case "doorBusy":
        this.knocks
          .get(String(frame.knockId))
          ?.finish(
            new DoorKnockEnded(
              frame.type === "doorAbsent" ? "absent" : "busy-server",
              typeof frame.retryAfterSeconds === "number"
                ? frame.retryAfterSeconds
                : undefined,
            ),
          );
        return;
      default:
        return;
    }
  }

  private request(frame: Frame & { requestId: string }): Promise<Frame> {
    const { promise, resolve, reject } = Promise.withResolvers<Frame>();
    if (this.closedError) {
      reject(this.closedError);
      return promise;
    }
    const unanswered = setTimeout(
      () => reject(new DoorClosedError("The signaling server did not answer.")),
      this.requestMs,
    );
    this.pending.set(frame.requestId, { resolve, reject });
    try {
      this.send(frame);
    } catch (error) {
      reject(error);
    }
    return promise.finally(() => {
      clearTimeout(unanswered);
      this.pending.delete(frame.requestId);
    });
  }

  /** Register a door under `doorKey`. `replace` swaps out a holder that
   * proved the same key; another key's door is reported as held. */
  async open(
    locator: string,
    doorKey: DoorSigningKey,
    replace = false,
  ): Promise<DoorOpenOutcome> {
    if (!isDoorLocator(locator)) throw Error("Invalid door locator.");
    const requestId = crypto.randomUUID();
    const proof = await signDoor(
      doorKey,
      doorOpenProofBytes(this.host, this.challengeId, locator, requestId),
    );
    const answer = await this.request({
      type: "doorOpen",
      protocolVersion: DOOR_PROTOCOL_VERSION,
      requestId,
      locator,
      doorKey: doorKey.publicKey.toBase64(BASE64URL),
      proof: proof.toBase64(BASE64URL),
      ...(replace && { replace: true }),
    });
    if (answer.type === "doorOpened") return { kind: "opened" };
    if (answer.type === "doorHeld")
      return { kind: "held", doorKey: String(answer.doorKey) };
    return { kind: "refused", reason: String(answer.reason) };
  }
  /** Forget a door this socket holds. */
  async close(locator: string): Promise<void> {
    await this.request({
      type: "doorClose",
      protocolVersion: DOOR_PROTOCOL_VERSION,
      requestId: crypto.randomUUID(),
      locator,
    });
  }
  /** Knock at a door. The knock ends at once when nobody holds it. */
  knock(locator: string): DoorKnock {
    if (!isDoorLocator(locator)) throw Error("Invalid door locator.");
    const knockId = crypto
      .getRandomValues(new Uint8Array(16))
      .toBase64(BASE64URL);
    const knock = new DoorKnock(this, knockId, locator, "arrival");
    this.knocks.set(knockId, knock);
    this.send({
      type: "doorKnock",
      protocolVersion: DOOR_PROTOCOL_VERSION,
      knockId,
      locator,
    });
    return knock;
  }
  /**
   * The operator's capped relay, asked for on this socket and signed with
   * its login key. The server grants it only to a socket that holds a door
   * or that a door's holder accepted.
   */
  relay(): RelayIssuer {
    return createSignalingRelayIssuer({
      channel: this,
      host: this.host,
      protocolVersion: DOOR_PROTOCOL_VERSION,
      peerId: this.peerId,
      challengeId: this.challengeId,
      send: (frame) => {
        if (this.closedError) throw this.closedError;
        this.ws.send(frame);
      },
      onClose: (listener) => {
        let listening = true;
        void this.closedPromise.then(() => {
          if (listening) listener();
        });
        return () => {
          listening = false;
        };
      },
      current: () => this.isOpen,
      sign: async (message) =>
        new Uint8Array(
          await crypto.subtle.sign(
            { name: "Ed25519" },
            this.login.privateKey,
            message,
          ),
        ).toHex(),
    });
  }
  onKnock(handler: (knock: DoorKnock) => void) {
    this.knockHandler = handler;
  }
  onReplaced(handler: (locator: string, doorKey?: string) => void) {
    this.replacedHandler = handler;
  }
  get isOpen() {
    return !this.closedError;
  }
  /** The raw Ed25519 key this socket logged in with. */
  get loginKey(): Uint8Array {
    return this.login.publicKey;
  }
  /** Resolves when the socket closes, for any reason. */
  get closedAt(): Promise<DoorClosedError> {
    return this.closedPromise;
  }
  disconnect() {
    try {
      this.ws.close(1000);
    } catch {
      /* Already closed. */
    }
    this.closed(new DoorClosedError("Closed by this browser.", 1000));
  }
}
