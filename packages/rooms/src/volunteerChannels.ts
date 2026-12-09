import { hasRelayCandidate } from "@p2party/net";
import {
  MAX_SESSION_HANDSHAKE_FRAME_BYTES,
  readSigningIdentityId,
} from "@p2party/session";
import type { P2PartySession } from "@p2party/session";
import { iceConfig } from "./defaults";
import {
  VOLUNTEER_DEFAULT_BYTES,
  VOLUNTEER_INTRO_MS,
  VOLUNTEER_MAX_BYTES,
  VOLUNTEER_MAX_SDP,
} from "./volunteerLimits";
export const MAX_HANDSHAKE_RECORD = 1 + MAX_SESSION_HANDSHAKE_FRAME_BYTES;
export const MAX_RECORD = 65_536;
export type VolunteerRole = "initiator" | "responder";
export type VolunteerDescription = { type: "offer" | "answer"; sdp: string };
export type VolunteerContact = {
  version: 1;
  role: VolunteerRole;
  identity: string;
  fingerprint: string;
};
export type VolunteerStatus =
  | "waiting"
  | "authenticating"
  | "connecting"
  | "connected"
  | "forwarding"
  | "complete"
  | "closed"
  | "expired"
  | "failed";
export type VolunteerEndpointStatus =
  | VolunteerStatus
  | "contacting-volunteer"
  | "volunteer-unconfirmed"
  | "waiting-for-person";
/**
 * Why a volunteer's introduction ended: `expired` (its time ran out),
 * `unreachable` (an endpoint did not reach the volunteer within 20 s),
 * `limit` (the volunteer's byte or record limit was reached), `buffer` (the
 * volunteer could not forward a record: its connection to the other person
 * held too much unsent data), `link` (the guest's direct connection to the
 * volunteer closed before it started), or `failed` (anything else).
 */
export type VolunteerProblem =
  "expired" | "unreachable" | "limit" | "buffer" | "link" | "failed";

export type VolunteerOptions<
  Status extends VolunteerEndpointStatus = VolunteerStatus,
> = {
  expiresAt?: number;
  onStatus?: (value: Status) => void;
  /** Why the introduction ended, as a code for the page to word. */
  onError?: (problem: VolunteerProblem) => void;
};

// Only these short control records are interpreted by the volunteer. The other
// tags carry SDK handshake records, Merkle roots and sealed chunks verbatim.
export const START = 0,
  READY = 1,
  HELLO = 2,
  ROOT = 3,
  CHUNK = 4,
  DONE = 5;
const MAX_BUFFERED = 4 * MAX_RECORD;
const LABEL = "p2party-volunteer-v1";
/** How long a description that is carried by hand waits for the browser to
 * find its candidates: nothing can follow such a description. */
export const GATHER_MS = 8000;
/** Candidates one end of a link may trickle, and the length of one. */
export const MAX_LINK_CANDIDATES = 64;
export const MAX_CANDIDATE_CHARS = 512;

export function opposite(role: VolunteerRole): VolunteerRole {
  return role === "initiator" ? "responder" : "initiator";
}
export function assertRole(role: VolunteerRole) {
  if (role !== "initiator" && role !== "responder")
    throw new Error("Invalid endpoint role.");
}
export function limitBytes(value = VOLUNTEER_DEFAULT_BYTES) {
  if (!Number.isSafeInteger(value) || value < 1 || value > VOLUNTEER_MAX_BYTES)
    throw new Error("Invalid introduction byte limit.");
  return value;
}
export function deadline(expiresAt?: number) {
  const now = Date.now(),
    limit = now + VOLUNTEER_INTRO_MS;
  if (expiresAt === undefined) return limit;
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now)
    throw new Error("This introduction expired.");
  return Math.min(expiresAt, limit);
}
export function validateContact(value: VolunteerContact, role: VolunteerRole) {
  if (
    value?.version !== 1 ||
    value.role !== role ||
    typeof value.identity !== "string" ||
    typeof value.fingerprint !== "string" ||
    !readSigningIdentityId(value.identity) ||
    !/^[a-f0-9]{64}$/.test(value.fingerprint)
  )
    throw new Error(
      "Use the other person's public contact card for this introduction.",
    );
}

export function fingerprint(
  description: VolunteerDescription,
  type: VolunteerDescription["type"],
) {
  const sdp = description?.sdp;
  if (
    description?.type !== type ||
    typeof sdp !== "string" ||
    sdp.length > VOLUNTEER_MAX_SDP ||
    !sdp.startsWith("v=0\r\n") ||
    sdp.split(/^m=/m).length !== 2 ||
    !/^m=application \d+ (?:UDP\/DTLS\/SCTP|DTLS\/SCTP) (?:webrtc-datachannel|5000)\r?$/m.test(
      sdp,
    )
  )
    throw new Error("Expected one WebRTC data channel description.");
  return certificateFingerprint(sdp);
}

export function certificateFingerprint(sdp: string) {
  const pins = [
    ...sdp.matchAll(
      /^a=fingerprint:sha-256 ((?:[0-9a-f]{2}:){31}[0-9a-f]{2})\r?$/gim,
    ),
  ].map((m) => m[1].replaceAll(":", "").toLowerCase());
  if (!pins.length || pins.some((pin) => pin !== pins[0]))
    throw new Error("Invalid WebRTC certificate fingerprint.");
  return pins[0];
}

export function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((yes) => {
    resolve = yes;
  });
  return { promise, resolve };
}
export function until<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    void promise.catch(() => {});
    return Promise.reject(signal.reason);
  }
  return new Promise<T>((resolve, reject) => {
    const abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
    void promise
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", abort));
  });
}

// An inbox has one reader and holds at most four full records while the SDK is
// decrypting or the other endpoint is finishing the handshake.
export class Inbox {
  constructor(
    private maxRecords = 8,
    private maxBytes = MAX_BUFFERED,
  ) {}
  private readonly queue: Uint8Array<ArrayBuffer>[] = [];
  private wake = deferred<void>();
  push(record: Uint8Array<ArrayBuffer>) {
    if (
      this.queue.length >= this.maxRecords ||
      this.queue.reduce(
        (sum, item) => sum + item.byteLength,
        record.byteLength,
      ) > this.maxBytes
    )
      throw new Error("Peer exceeded the receive buffer.");
    this.queue.push(record);
    this.wake.resolve();
  }
  /** The next record, whatever its tag. */
  async next(signal: AbortSignal): Promise<Uint8Array<ArrayBuffer>> {
    signal.throwIfAborted();
    if (!this.queue.length) await until(this.wake.promise, signal);
    const record = this.queue.shift();
    if (!this.queue.length) this.wake = deferred<void>();
    if (!record) throw new Error("Unexpected introduction record.");
    return record;
  }
  async read(tag: number, signal: AbortSignal) {
    signal.throwIfAborted();
    if (!this.queue.length) await until(this.wake.promise, signal);
    const record = this.queue.shift();
    if (!this.queue.length) this.wake = deferred<void>();
    if (!record || record[0] !== tag)
      throw new Error("Unexpected introduction record.");
    return record.subarray(1);
  }
  clear() {
    this.queue.length = 0;
    this.wake = deferred<void>();
  }
}

export function packet(tag: number, payload?: Uint8Array) {
  const out = new Uint8Array((payload?.byteLength ?? 0) + 1);
  out[0] = tag;
  if (payload) out.set(payload, 1);
  return out;
}

export interface LinkOptions {
  label?: string;
  useStun?: boolean;
  lookupUrls?: string[];
  certificate?: RTCCertificate;
  /** Use the other end's relay candidates. Without it a link is direct:
   * a relay candidate in a description refuses it, and a trickled one is
   * left unused. */
  allowRelay?: boolean;
  /** The TURN server of an operator's relay grant this browser holds: the
   * link also gathers relay candidates from it (see operatorRelay.ts). */
  relayServers?: RTCIceServer[];
  relayOnly?: boolean;
  initiator: boolean;
  onRecord: (data: Uint8Array<ArrayBuffer>) => void;
  /** The link failed. `problem` is `buffer` when handling a record sent one
   * on a link whose buffer was full, as a volunteer forwarding it does. */
  onFailure: (message: string, problem?: VolunteerProblem) => void;
  disconnectGraceMs?: () => number | undefined;
}
/** A record a link could not take: its unsent data was at the limit. */
class BufferFull extends Error {
  constructor() {
    super("The peer connection reached its buffer limit.");
  }
}

export async function gatherLinkCandidates(
  pc: RTCPeerConnection,
  signal: AbortSignal,
  gatherMs?: number,
) {
  // At an ICE restart some browsers still report the previous generation
  // as complete when setLocalDescription resolves. Its candidates do not
  // belong to the new offer. Wait for this description to gain candidates.
  const complete = () =>
    pc.iceGatheringState === "complete" &&
    /^a=candidate:/m.test(pc.localDescription?.sdp ?? "");
  if (gatherMs !== undefined && !complete()) {
    const gathered = deferred<void>();
    const done = () => {
      if (complete()) gathered.resolve();
    };
    pc.addEventListener("icegatheringstatechange", done);
    pc.addEventListener("icecandidate", done);
    const timer = setTimeout(() => gathered.resolve(), gatherMs);
    try {
      done();
      await until(gathered.promise, signal);
    } finally {
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", done);
      pc.removeEventListener("icecandidate", done);
    }
  }
}

/** A tab closing or reloading aborts its SCTP association (User-Initiated
 * Abort, cause 12). Chromium reports the cause code. Firefox and WebKit
 * leave it null and carry the cause only in the message. */
export function peerAborted(
  error:
    | Pick<RTCError, "errorDetail" | "sctpCauseCode" | "message">
    | null
    | undefined,
): boolean {
  return (
    error?.errorDetail === "sctp-failure" &&
    (error.sctpCauseCode === 12 ||
      (error.sctpCauseCode == null &&
        /user-initiated abort/i.test(error.message)))
  );
}

export class VolunteerLink {
  readonly pc: RTCPeerConnection;
  /** Open a companion transport with this authenticated link’s exact ICE grant and certificate. */
  readonly companion: () => RTCPeerConnection;
  readonly opened = deferred<void>();
  private channel?: RTCDataChannel;
  private closed = false;
  private disconnected?: ReturnType<typeof setTimeout>;
  private interruption?: number;
  private peerClosed = false;
  /** The remote endpoint closed this channel while its transport was connected. */
  get closedByPeer() {
    return this.peerClosed;
  }
  // This end's candidates, kept until someone listens; null ends them.
  private found: (string | null)[] = [];
  private gathered = false;
  private listener?: (candidate: string | null) => void;
  // The other end's, kept until its description is applied.
  private readonly early: (string | null)[] = [];
  private remoteSet = false;
  private remoteCount = 0;
  private readonly allowRelay: boolean;
  get disconnectedSince() {
    return this.interruption;
  }
  constructor(options: LinkOptions) {
    this.allowRelay = options.allowRelay === true;
    const lookup = iceConfig(options.useStun ? (options.lookupUrls ?? []) : []);
    this.companion = () =>
      new RTCPeerConnection({
        iceServers: [
          ...(lookup.iceServers ?? []),
          ...(options.relayServers ?? []),
        ],
        iceTransportPolicy: options.relayOnly ? "relay" : "all",
        certificates: options.certificate ? [options.certificate] : undefined,
      });
    this.pc = this.companion();
    const fail = (message: string, problem?: VolunteerProblem) => {
      if (!this.closed) options.onFailure(message, problem);
    };
    const adopt = (channel: RTCDataChannel) => {
      if (
        this.channel ||
        channel.label !== (options.label ?? LABEL) ||
        !channel.ordered ||
        channel.maxPacketLifeTime !== null ||
        channel.maxRetransmits !== null
      ) {
        channel.close();
        fail("Unexpected WebRTC channel.");
        return;
      }
      this.channel = channel;
      channel.binaryType = "arraybuffer";
      channel.onopen = () => this.opened.resolve();
      channel.onclose = () => {
        this.peerClosed = this.pc.connectionState === "connected";
        fail("A peer closed the connection.");
      };
      channel.onerror = (event) => {
        this.peerClosed =
          this.pc.connectionState === "connected" && peerAborted(event.error);
        fail("The data channel was interrupted.");
      };
      channel.onmessage = ({ data }) => {
        if (this.closed) return;
        if (
          !(data instanceof ArrayBuffer) ||
          !data.byteLength ||
          data.byteLength > MAX_RECORD
        ) {
          fail("The peer sent an invalid record.");
          return;
        }
        try {
          options.onRecord(new Uint8Array(data));
        } catch (error) {
          fail(
            error instanceof Error
              ? error.message
              : "The peer sent an invalid record.",
            error instanceof BufferFull ? "buffer" : undefined,
          );
        }
      };
    };
    this.pc.ondatachannel = ({ channel }) => adopt(channel);
    this.pc.onicecandidate = ({ candidate }) => {
      // An empty candidate line ends one generation; null ends them all.
      if (this.closed || this.gathered || candidate?.candidate === "") return;
      const line = candidate ? candidate.candidate : null;
      if (line === null) this.gathered = true;
      if (this.listener) this.listener(line);
      else this.found.push(line);
    };
    this.pc.onconnectionstatechange = () => {
      clearTimeout(this.disconnected);
      if (this.pc.connectionState === "disconnected") {
        this.interruption ??= Date.now();
        this.disconnected = setTimeout(
          () => fail("The peer did not reconnect."),
          Math.max(
            0,
            this.interruption +
              (options.disconnectGraceMs?.() ?? 8000) -
              Date.now(),
          ),
        );
      } else if (this.pc.connectionState === "connected") {
        this.interruption = undefined;
      }
      if (
        this.pc.connectionState === "failed" ||
        this.pc.connectionState === "closed"
      )
        fail("The WebRTC connection ended.");
    };
    if (options.initiator)
      adopt(this.pc.createDataChannel(options.label ?? LABEL));
  }
  send(bytes: Uint8Array<ArrayBuffer>) {
    const dc = this.channel;
    if (!dc || dc.readyState !== "open")
      throw new Error("The data channel is closed.");
    if (
      bytes.byteLength > MAX_RECORD ||
      dc.bufferedAmount + bytes.byteLength > MAX_BUFFERED
    )
      throw new BufferFull();
    dc.send(bytes);
  }
  async writable(bytes: number, signal: AbortSignal) {
    const dc = this.channel;
    if (!dc || dc.readyState !== "open" || bytes > MAX_BUFFERED)
      throw new Error("The data channel is unavailable.");
    if (dc.bufferedAmount + bytes <= MAX_BUFFERED) return;
    dc.bufferedAmountLowThreshold = Math.floor(MAX_BUFFERED / 2);
    const drained = deferred<void>();
    const check = () => {
      if (dc.bufferedAmount + bytes <= MAX_BUFFERED) drained.resolve();
    };
    dc.addEventListener("bufferedamountlow", check);
    try {
      check();
      await until(
        drained.promise,
        AbortSignal.any([signal, AbortSignal.timeout(8000)]),
      );
    } finally {
      dc.removeEventListener("bufferedamountlow", check);
    }
  }
  /**
   * This end's description. It is returned at once, without candidates:
   * they follow through {@link onCandidate}, over the path that carries the
   * description. With `gatherMs`, for a description nothing can follow (a
   * code carried by hand, or one made only to look at its candidates), it
   * waits that long for the browser to finish gathering and returns them
   * inside the description.
   */
  async local(
    type: "offer" | "answer",
    signal: AbortSignal,
    gatherMs?: number,
    restart = false,
  ): Promise<VolunteerDescription> {
    const pc = this.pc;
    signal.throwIfAborted();
    const description = await until(
      type === "offer"
        ? pc.createOffer(restart ? { iceRestart: true } : undefined)
        : pc.createAnswer(),
      signal,
    );
    await until(pc.setLocalDescription(description), signal);
    await gatherLinkCandidates(pc, signal, gatherMs);
    const result = { type, sdp: pc.localDescription?.sdp ?? "" };
    fingerprint(result, type);
    if (gatherMs !== undefined) {
      if (!/^a=candidate:/m.test(result.sdp))
        throw new Error("The browser found no usable network candidate.");
      // The description holds the candidates found so far.
      this.found = this.found.filter((candidate) => candidate === null);
    }
    return result;
  }
  /** This end's candidates as the browser finds them, those found so far
   * first; null once there are no more. One listener. */
  onCandidate(listener: (candidate: string | null) => void) {
    this.listener = listener;
    for (const candidate of this.found.splice(0)) listener(candidate);
  }
  /**
   * A candidate the other end trickled (null: it has no more). It is kept
   * until that end's description is applied. A link takes at most
   * {@link MAX_LINK_CANDIDATES}; one the browser cannot use is skipped.
   */
  async addCandidate(candidate: string | null) {
    if (this.closed) return;
    if (candidate !== null) {
      if (
        typeof candidate !== "string" ||
        candidate.length > MAX_CANDIDATE_CHARS ||
        !/^candidate:[\x20-\x7e]+$/u.test(candidate)
      )
        throw new Error("Invalid connection candidate.");
      if (++this.remoteCount > MAX_LINK_CANDIDATES)
        throw new Error("The peer sent too many connection candidates.");
      // A direct link leaves a relay candidate unused.
      if (!this.allowRelay && hasRelayCandidate(candidate)) return;
    }
    if (!this.remoteSet) this.early.push(candidate);
    else await this.apply(candidate);
  }
  private async apply(candidate: string | null) {
    await this.pc
      .addIceCandidate({ candidate: candidate ?? "", sdpMLineIndex: 0 })
      .catch(() => {});
  }
  async remote(
    description: VolunteerDescription,
    type: "offer" | "answer",
    signal: AbortSignal,
    pinned?: string,
  ) {
    const actual = fingerprint(description, type);
    if (!this.allowRelay && hasRelayCandidate(description.sdp))
      throw Error("This invitation requires a direct WebRTC connection.");
    if (pinned && actual !== pinned)
      throw new Error("The direct certificate differs from your contact card.");
    await until(this.pc.setRemoteDescription(description), signal);
    this.remoteSet = true;
    for (const candidate of this.early.splice(0)) await this.apply(candidate);
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.disconnected);
    this.channel?.close();
    this.pc.close();
  }
}

export async function sendSdkMessage(
  session: P2PartySession,
  link: Pick<VolunteerLink, "send">,
  bytes: Uint8Array,
  check: () => void,
) {
  const envelope = await session.encrypt(bytes);
  check();
  if (envelope.frames.length !== 1)
    throw new Error("The message exceeded one introduction frame.");
  link.send(packet(ROOT, envelope.root));
  link.send(packet(CHUNK, envelope.frames[0]));
}

export async function readSdkMessage(
  session: P2PartySession,
  inbox: Inbox,
  signal: AbortSignal,
  frameLength: number,
) {
  const root = await inbox.read(ROOT, signal);
  if (root.length !== 64) throw new Error("Invalid message commitment.");
  const frame = await inbox.read(CHUNK, signal);
  if (frame.length !== frameLength) throw new Error("Invalid encrypted frame.");
  return session.decrypt({ protocolVersion: 4, root, frames: [frame] });
}
