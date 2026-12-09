import { NativeRoomCall } from "./nativeRoomCall";
import type { DynamicGroupLink } from "./dynamicGroupLink";
import type { DynamicFrame } from "./dynamicGroupWire";
import {
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import type { GroupContentKey } from "./groupEnvelopeApi";
import type { GroupEnvelopeSession } from "./groupEnvelopeSession";
import type { SealedPart } from "./roomContent";
import { openRoomVoiceMeter } from "./roomVoiceMeter";
import {
  CallPlayback,
  MAX_LIVE_CHUNK,
  callFormats,
  callKinds,
  encodeCall,
  type RoomCallKind,
} from "./roomCallMedia";
export type { RoomCallKind } from "./roomCallMedia";

export interface RoomCallState {
  audio: boolean;
  video: boolean;
  pending: readonly RoomCallKind[];
  /** Members currently sharing, including invitations awaiting local playback consent. */
  offers: readonly { peer: string; kind: RoomCallKind }[];
  /** Other members whose players recently confirmed this device's stream is playing. */
  playingFor: Readonly<Record<RoomCallKind, number>>;
  /** Members with a current stream who still subscribe to this kind of media. */
  sendingTo: Readonly<Record<RoomCallKind, number>>;
  streams: readonly {
    peer: string;
    kind: RoomCallKind;
    url: string;
    mediaStream?: MediaStream;
    paused?: boolean;
  }[];
}
export const NO_ROOM_CALL: RoomCallState = {
  audio: false,
  video: false,
  pending: [],
  offers: [],
  playingFor: { audio: 0, video: 0 },
  sendingTo: { audio: 0, video: 0 },
  streams: [],
};
type Key = NonNullable<Awaited<ReturnType<GroupEnvelopeSession["sealFor"]>>>;
type Outgoing = Key & {
  hello: Uint8Array;
  since: number;
  next: number;
  confirmed: boolean;
  subscribed: boolean;
  writes: Promise<void>;
};
type CallEncoder = {
  stop?: () => void;
  startIndex?: number;
  playingUntil?: number;
};
type Incoming = {
  sharing: boolean;
  envelope: string;
  key: GroupContentKey;
  mime: string;
  voiceLevels: boolean;
  last: number;
};
type Pair = {
  peer: string;
  kind: RoomCallKind;
  signal: AbortController;
  creating: boolean;
  lastHello: number;
  newestOffer: number;
  lastAck: number;
  lastAckKind?: number;
  remoteDeclined?: boolean;
  lastRestart: number;
  lastRequestedRestart?: number;
  outgoing?: Outgoing;
  incoming?: Incoming;
  encoder?: CallEncoder;
  playback?: CallPlayback;
  playbackStart?: number;
  lastPlayingReport?: number;
};
interface Host {
  adaptiveMedia?: boolean;
  mediaEdge?: (id: string) => DynamicGroupLink | undefined;
  relayAddresses?: () => ReadonlySet<string>;
  signer: RollingSigner;
  groupId: string;
  envelopes: () =>
    Promise<Pick<GroupEnvelopeSession, "openKey" | "sealFor">> | undefined;
  send: (peer: string, index: number, part: SealedPart) => Promise<void>;
}
const encoder = new TextEncoder(),
  decoder = new TextDecoder("utf-8", { fatal: true });
// One addressed, signed envelope opens each direction. All later controls and fragments are sealed
// under that direction's key and use a distinct increasing index. An ACK reflects the other end's
// newly generated envelope ID, so a recorded offer alone can never subscribe someone to a capture.
const ACK = 0,
  BYE = 1,
  START = 2,
  FRAGMENT = 3,
  RESTART = 4,
  ACK_PAUSED = 5,
  PLAYING = 6,
  NOT_PLAYING = 7,
  VOICE_START = 8,
  VOICE_FRAGMENT = 9,
  DECLINE = 10;
const VOICE_LEVEL_FORMAT = "p2party/voice-level-v1";
const LISTEN_ONLY = "p2party/receive-only-v1";
const CALL_DOMAIN = "one-room/live-call/v1";
const RETRY_MS = 4000;
/** A choice to listen to a member, or to decline it, outlives a loss of its
 * connection for this long: the room's own grace for a member's return. */
const CONSENT_GRACE_MS = 75_000;
/** An envelope's indices end at 4096 for its reader. Its writer moves to a
 * fresh one before, as soon as a record passes this index. */
const ROLL_AT = 3900;
const EMPTY = new Uint8Array();
const helloBytes = (
  group: string,
  from: string,
  to: string,
  envelope: string,
  kind: RoomCallKind,
  time: number,
  mimes: readonly string[],
) => rollingBytes(CALL_DOMAIN, [group, from, to, envelope, kind, time, mimes]);

export class RoomCalls {
  private readonly native = new Map<
    string,
    { edge: DynamicGroupLink; audio: NativeRoomCall; video: NativeRoomCall }
  >();
  private readonly fallbackEdges = new WeakSet<DynamicGroupLink>();
  private readonly tracks = new Map<RoomCallKind, MediaStreamTrack>();
  private readonly pending = new Map<RoomCallKind, symbol>();
  private readonly pairs = new Map<string, Pair>();
  private readonly listenersByKind = {
    audio: new Set<string>(),
    video: new Set<string>(),
  };
  private readonly declinedByKind = {
    audio: new Set<string>(),
    video: new Set<string>(),
  };
  /** Since when a member this browser chose to hear or decline is away. */
  private readonly absentSince = new Map<string, number>();
  // An absent peer means the whole room. These choices survive a changed transport.
  private readonly muted = {
    audio: new Set<string | undefined>(),
    video: new Set<string | undefined>(),
  };
  private readonly listeners = new Set<() => void>();
  private reachable: readonly string[] = [];
  private state = NO_ROOM_CALL;
  private timer?: ReturnType<typeof setInterval>;
  private closed = false;
  private lastOfferTime = 0;
  private voiceMeter?: ReturnType<typeof openRoomVoiceMeter>;
  constructor(private readonly host: Host) {}
  /** The current local camera track for a muted self-view. Its lifetime belongs to the call. */
  get cameraPreview(): MediaStreamTrack | undefined {
    return this.tracks.get("video");
  }
  /** Associates a received stream with its native player so trimming protects its playhead. */
  bindPlayback(
    peer: string,
    kind: RoomCallKind,
    url: string,
    element: HTMLMediaElement,
  ) {
    const playback = this.pairs.get(peer + "/" + kind)?.playback;
    if (playback?.url === url) return playback.bindPlayer(element);
    return undefined;
  }
  /** Local microphone level, or a playing peer's level at its audio element's currentTime (0–1). */
  voiceLevel(peer?: string, currentTime?: number): number | undefined {
    if (peer === undefined) return this.voiceMeter?.level();
    const direct = this.native.get(peer);
    if (direct) return direct.audio.level();
    const p = this.pairs.get(peer + "/audio");
    if (p?.lastPlayingReport === undefined || currentTime === undefined)
      return undefined;
    return p.playback?.voiceLevelAt(currentTime);
  }
  readonly snapshot = () => this.state;
  readonly subscribe = (cb: () => void) => {
    this.listeners.add(cb);
    return () => {
      this.listeners.delete(cb);
    };
  };
  /** Does this listener accept this kind of incoming media from the room or this member? */
  receiving(kind: RoomCallKind, peer?: string) {
    const muted = this.muted[kind];
    return !muted.has(undefined) && !muted.has(peer);
  }
  /** Whether this peer's offered medium has local consent to play. */
  listening(kind: RoomCallKind, peer: string) {
    return (
      this.receiving(kind, peer) &&
      (this.tracks.has(kind) || this.listenersByKind[kind].has(peer))
    );
  }
  /** Explicitly decline an incoming peer's offer so the caller knows this recipient declined. */
  decline(kind: RoomCallKind, peer: string) {
    if (this.closed || !callKinds.includes(kind)) return;
    this.listenersByKind[kind].delete(peer);
    this.declinedByKind[kind].add(peer);
    const direct = this.native.get(peer);
    if (direct) {
      direct[kind].decline();
      this.changed();
      return;
    }
    this.sync();
    const pair = this.pairs.get(peer + "/" + kind);
    if (pair) {
      if (!this.listening(kind, peer)) this.stopPlayback(pair);
      if (pair.outgoing) void this.ack(pair, true).catch(() => {});
    }
    this.changed();
  }
  /** Whether this peer has declined this device's active outgoing stream. */
  declined(kind: RoomCallKind, peer: string) {
    if (!this.tracks.has(kind)) return false;
    const direct = this.native.get(peer);
    if (direct) return direct[kind].declinedByRemote;
    return !!this.pairs.get(peer + "/" + kind)?.remoteDeclined;
  }
  /** Accept or stop one member's incoming call without opening a capture device. */
  setListening(kind: RoomCallKind, peer: string, on: boolean) {
    if (this.closed || !callKinds.includes(kind)) return;
    const listeners = this.listenersByKind[kind];
    if (on) {
      if (
        !this.receiving(kind, peer) ||
        !this.state.offers.some((o) => o.peer === peer && o.kind === kind)
      )
        return;
      listeners.add(peer);
      this.declinedByKind[kind].delete(peer);
    } else listeners.delete(peer);
    this.sync();
    const pair = this.pairs.get(peer + "/" + kind);
    if (pair) {
      if (!this.listening(kind, peer)) this.stopPlayback(pair);
      if (pair.outgoing) void this.ack(pair, true).catch(() => {});
    }
    this.changed();
  }
  /** Change local playback. A matching active call updates its sealed subscription. */
  setReceiving(kind: RoomCallKind, on: boolean, peer?: string) {
    if (this.closed || !callKinds.includes(kind)) return;
    const muted = this.muted[kind];
    if (muted.has(peer) === !on) return;
    const affected = [...this.pairs.values()].filter(
      (p) =>
        p.kind === kind &&
        (peer === undefined || p.peer === peer) &&
        this.receiving(kind, p.peer) !== on,
    );
    if (on) muted.delete(peer);
    else muted.add(peer);
    for (const [id, pair] of this.native)
      pair[kind].update(this.tracks.get(kind), this.listening(kind, id));
    for (const p of affected) {
      if (this.receiving(kind, p.peer) !== on) continue;
      if (!on) this.stopPlayback(p);
      void this.ack(p, true).catch(() => {});
    }
    this.changed();
  }
  /** Report playback of this particular player to its sender through the existing sealed call. */
  setPlaying(peer: string, kind: RoomCallKind, playing: boolean, url: string) {
    const direct = this.native.get(peer);
    if (direct) return direct[kind].report(playing, url);
    const p = this.pairs.get(peer + "/" + kind);
    if (
      !p?.incoming ||
      !p.outgoing?.confirmed ||
      p.playback?.url !== url ||
      !p.playbackStart
    )
      return;
    const now = Date.now();
    if (playing) {
      if (
        !this.receiving(kind, peer) ||
        (p.lastPlayingReport !== undefined &&
          now - p.lastPlayingReport < RETRY_MS)
      )
        return;
      p.lastPlayingReport = now;
    } else {
      if (p.lastPlayingReport === undefined) return;
      p.lastPlayingReport = undefined;
    }
    // Bind reports to the sender's key and START index. A replaced player cannot confirm a new stream.
    const report = new Uint8Array(66);
    report.set(Uint8Array.fromHex(p.incoming.envelope));
    new DataView(report.buffer).setUint16(64, p.playbackStart);
    void this.send(p, playing ? PLAYING : NOT_PLAYING, report).catch(() => {});
  }
  private updatePlaying(encoder: CallEncoder, until?: number) {
    const previous = encoder.playingUntil;
    encoder.playingUntil = until;
    if (
      until === undefined
        ? previous !== undefined
        : previous === undefined || previous <= Date.now()
    )
      this.changed();
  }
  private changed() {
    const playingFor = { audio: 0, video: 0 };
    const sendingTo = { audio: 0, video: 0 };
    for (const pair of this.pairs.values()) {
      const out = pair.outgoing,
        encoder = pair.encoder;
      if (
        !out?.confirmed ||
        !out.subscribed ||
        encoder?.startIndex === undefined
      )
        continue;
      sendingTo[pair.kind]++;
      if (
        encoder.playingUntil !== undefined &&
        encoder.playingUntil > Date.now()
      )
        playingFor[pair.kind]++;
    }
    const streams: Array<RoomCallState["streams"][number]> = [];
    const offers: Array<RoomCallState["offers"][number]> = [];
    for (const p of this.pairs.values())
      if (p.incoming?.sharing) offers.push({ peer: p.peer, kind: p.kind });
    for (const pair of this.native.values())
      for (const kind of callKinds) {
        const call = pair[kind],
          stream = call.stream;
        if (call.offered) offers.push({ peer: pair.edge.peer!.identity, kind });
        if (call.playing) playingFor[kind]++;
        if (call.sending) sendingTo[kind]++;
        if (stream) streams.push(stream);
      }
    this.state = {
      audio: this.tracks.has("audio"),
      video: this.tracks.has("video"),
      pending: [...this.pending.keys()],
      offers,
      playingFor,
      sendingTo,
      streams: streams.concat(
        [...this.pairs.values()].flatMap((p) =>
          p.playback
            ? [{ peer: p.peer, kind: p.kind, url: p.playback.url }]
            : [],
        ),
      ),
    };
    for (const cb of this.listeners) cb();
  }
  async setEnabled(kind: RoomCallKind, on: boolean) {
    if (this.closed || !callKinds.includes(kind))
      throw Error("The room is closed.");
    if (!on) {
      this.pending.delete(kind);
      if (kind === "audio") {
        this.voiceMeter?.close();
        this.voiceMeter = undefined;
      }
      this.tracks.get(kind)?.stop();
      this.tracks.delete(kind);
      for (const p of this.pairs.values())
        if (p.kind === kind) this.drop(p, true);
      this.sync();
      this.changed();
      return;
    }
    if (this.tracks.has(kind) || this.pending.has(kind)) return;
    if (
      (!this.host.adaptiveMedia && !callFormats(kind).length) ||
      !globalThis.navigator?.mediaDevices?.getUserMedia
    )
      throw Error("This browser cannot make this call.");
    const request = Symbol();
    this.pending.set(kind, request);
    const meter = kind === "audio" ? openRoomVoiceMeter() : undefined;
    if (meter) this.voiceMeter = meter;
    this.changed();
    try {
      const capture = await navigator.mediaDevices.getUserMedia(
        kind === "audio"
          ? {
              audio: this.host.adaptiveMedia
                ? ({
                    channelCount: { ideal: 1 },
                    echoCancellation: { ideal: true },
                    noiseSuppression: { ideal: true },
                    autoGainControl: { ideal: true },
                    latency: { ideal: 0 },
                  } as MediaTrackConstraints)
                : true,
            }
          : {
              video: {
                width: { ideal: 480 },
                height: { ideal: 360 },
                frameRate: { ideal: 15, max: 24 },
              },
            },
      );
      const track = capture
        .getTracks()
        .find((t) => t.kind === kind && t.readyState === "live");
      for (const t of capture.getTracks()) if (t !== track) t.stop();
      if (!track) throw Error("The capture device did not provide a track.");
      if (this.closed || this.pending.get(kind) !== request) {
        track.stop();
        return;
      }
      this.tracks.set(kind, track);
      this.declinedByKind[kind].clear();
      // A sealed receive-only hello describes the old capture state.
      for (const p of this.pairs.values())
        if (p.kind === kind && p.outgoing) this.drop(p, true);
      meter?.attach(track);
      track.addEventListener(
        "ended",
        () => {
          if (this.tracks.get(kind) === track)
            void this.setEnabled(kind, false);
        },
        { once: true },
      );
      this.sync();
    } finally {
      if (meter && this.voiceMeter === meter && !this.tracks.has("audio")) {
        meter.close();
        this.voiceMeter = undefined;
      }
      if (this.pending.get(kind) === request) {
        this.pending.delete(kind);
        this.changed();
      }
    }
  }
  /** The members this browser can reach now and, in `seated`, every member
   * still in the room. A member that is away keeps the visitor's choice to
   * hear or decline it for a short while; one that left loses it at once. */
  peers(identities: readonly string[], seated: readonly string[] = identities) {
    const now = Date.now();
    for (const kind of callKinds)
      for (const chosen of [
        this.listenersByKind[kind],
        this.declinedByKind[kind],
      ])
        for (const peer of chosen) {
          const since = this.absentSince.get(peer);
          if (
            !seated.includes(peer) ||
            (since !== undefined && now - since > CONSENT_GRACE_MS)
          )
            chosen.delete(peer);
          else if (since === undefined && !identities.includes(peer))
            this.absentSince.set(peer, now);
        }
    for (const peer of this.absentSince.keys())
      if (identities.includes(peer) || !seated.includes(peer))
        this.absentSince.delete(peer);
    this.reachable = identities;
    this.sync();
  }
  private fallback(edge: DynamicGroupLink, announce: boolean) {
    if (this.closed || this.fallbackEdges.has(edge)) return;
    this.fallbackEdges.add(edge);
    if (announce)
      void edge
        .send({ kind: "room-media", action: "fallback" })
        .catch(() => {});
    this.sync();
    this.changed();
  }
  receiveNative(edge: DynamicGroupLink, frame: DynamicFrame) {
    if (
      this.closed ||
      !edge.peer ||
      this.host.mediaEdge?.(edge.peer.identity) !== edge
    )
      return;
    if (frame.action === "fallback") {
      this.fallback(edge, false);
      return;
    }
    const pair = this.native.get(edge.peer.identity);
    if (
      pair?.edge === edge &&
      (frame.medium === "audio" || frame.medium === "video")
    ) {
      const medium = frame.medium,
        call = pair[medium],
        sharing = call.offered;
      call.accept(frame);
      if (sharing && !call.offered) {
        this.declinedByKind[medium].delete(edge.peer.identity);
        if (this.listenersByKind[medium].delete(edge.peer.identity))
          this.sync();
      }
    }
  }
  private pair(peer: string, kind: RoomCallKind) {
    const id = peer + "/" + kind;
    let p = this.pairs.get(id);
    if (!p) {
      p = {
        peer,
        kind,
        signal: new AbortController(),
        creating: false,
        lastHello: 0,
        newestOffer: 0,
        lastAck: 0,
        lastRestart: 0,
      };
      this.pairs.set(id, p);
    }
    return p;
  }
  private sync() {
    for (const [peer, pair] of this.native) {
      if (
        this.reachable.includes(peer) &&
        this.host.mediaEdge?.(peer) === pair.edge &&
        !this.fallbackEdges.has(pair.edge)
      )
        continue;
      pair.audio.close();
      pair.video.close();
      this.native.delete(peer);
      this.changed();
    }
    for (const peer of this.reachable) {
      const edge = this.host.mediaEdge?.(peer);
      if (!edge?.supportsAdaptiveMedia || this.fallbackEdges.has(edge))
        continue;
      const make = (kind: RoomCallKind) =>
        new NativeRoomCall({
          edge,
          kind,
          offerer: this.host.signer.identity < peer,
          envelopes: this.host.envelopes,
          relayAddresses: this.host.relayAddresses!,
          speech: () => this.native.get(peer)?.audio.sending ?? false,
          speechImpaired: () => this.native.get(peer)?.audio.impaired ?? false,
          changed: () => this.changed(),
          fallback: () => this.fallback(edge, true),
        });
      const pair = this.native.get(peer) ?? {
        edge,
        audio: make("audio"),
        video: make("video"),
      };
      this.native.set(peer, pair);
      for (const kind of callKinds)
        pair[kind].update(this.tracks.get(kind), this.listening(kind, peer));
    }
    for (const p of this.pairs.values())
      if (!this.reachable.includes(p.peer) || this.native.has(p.peer))
        this.drop(p);
    for (const peer of this.reachable)
      for (const kind of callKinds) {
        if (
          this.native.has(peer) ||
          (!this.tracks.has(kind) &&
            !this.listening(kind, peer) &&
            !this.declinedByKind[kind].has(peer))
        )
          continue;
        const p = this.pair(peer, kind);
        if (!p.outgoing) void this.offer(p);
      }
    if (this.pairs.size && !this.timer)
      this.timer = setInterval(() => {
        for (const p of this.pairs.values()) {
          const out = p.outgoing;
          const encoder = p.encoder;
          if (
            encoder?.playingUntil !== undefined &&
            Date.now() >= encoder.playingUntil
          )
            this.updatePlaying(encoder);
          const expectedAck =
            !this.listening(p.kind, p.peer) &&
            this.declinedByKind[p.kind].has(p.peer)
              ? DECLINE
              : this.listening(p.kind, p.peer)
                ? ACK
                : ACK_PAUSED;
          if (p.incoming && out && p.lastAckKind !== expectedAck)
            void this.ack(p).catch(() => {});
          if (out?.confirmed && out.next >= ROLL_AT) this.roll(p);
          else if (
            out &&
            (out.next >= ROLL_AT ||
              (!out.confirmed && Date.now() - out.since >= 90_000))
          ) {
            this.drop(p, true);
            this.sync();
            break;
          } else if (
            !out?.confirmed &&
            (this.tracks.has(p.kind) ||
              this.listening(p.kind, p.peer) ||
              this.declinedByKind[p.kind].has(p.peer))
          )
            void this.offer(p);
          else this.encode(p);
        }
      }, RETRY_MS);
    if (!this.pairs.size) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }
  private async offer(p: Pair, repeat = false) {
    if (
      p.creating ||
      p.signal.signal.aborted ||
      (!repeat && Date.now() - p.lastHello < RETRY_MS - 100)
    )
      return;
    p.creating = true;
    p.lastHello = Date.now();
    let candidate: Key | undefined;
    try {
      if (!p.outgoing) {
        const session = await this.host.envelopes();
        candidate = await session?.sealFor(p.peer, p.signal.signal);
        if (!candidate || p.signal.signal.aborted) return;
        const mimes: string[] = callFormats(p.kind);
        // Earlier peers select the first shared MIME and ignore this signed optional capability.
        if (!this.tracks.has(p.kind)) mimes.push(LISTEN_ONLY);
        else if (p.kind === "audio") mimes.push(VOICE_LEVEL_FORMAT);
        const time = Math.max(Date.now(), this.lastOfferTime + 1);
        this.lastOfferTime = time;
        const sig = await this.host.signer.sign(
          helloBytes(
            this.host.groupId,
            this.host.signer.identity,
            p.peer,
            candidate.envelope,
            p.kind,
            time,
            mimes,
          ),
        );
        const hello = await candidate.key.seal(
          0,
          encoder.encode(JSON.stringify([p.kind, time, mimes, sig])),
        );
        if (p.signal.signal.aborted) return;
        p.outgoing = {
          ...candidate,
          hello,
          since: time,
          next: 1,
          confirmed: false,
          subscribed: false,
          writes: Promise.resolve(),
        };
        candidate = undefined;
      }
      const out = p.outgoing;
      await this.host.send(p.peer, 0, {
        to: out.digest,
        envelope: out.envelope,
        capsule: out.capsule,
        body: out.hello,
      });
      if (p.incoming) await this.ack(p);
    } catch {
      /* The next room path or envelope advertisement retries this offer. */
    } finally {
      candidate?.key.wipe();
      p.creating = false;
    }
  }
  private send(
    p: Pair,
    tag: number,
    bytes: Uint8Array = EMPTY,
    encoder?: CallEncoder,
    level?: number,
  ) {
    const out = p.outgoing;
    if (!out) return Promise.reject(Error("The call is offline."));
    // Queued or in-flight media belongs to this capture, even if the peer resumes on the same key.
    const current = () =>
      p.outgoing === out &&
      (!encoder || (p.encoder === encoder && out.subscribed));
    const write = out.writes.then(async () => {
      p.signal.signal.throwIfAborted();
      if (!current()) return;
      const index = out.next++,
        headerLength = level === undefined ? 1 : 2;
      // Voice in 20 ms chunks uses fifty indices a second: do not wait for
      // the call timer to notice.
      if (index >= ROLL_AT && out.confirmed)
        queueMicrotask(() => {
          if (p.outgoing === out) this.roll(p);
        });
      const plain = new Uint8Array(headerLength + bytes.byteLength);
      plain[0] = tag;
      if (level !== undefined) {
        plain[0] = tag === START ? VOICE_START : VOICE_FRAGMENT;
        plain[1] = Math.round(level * 255);
      }
      plain.set(bytes, headerLength);
      const body = await out.key.seal(index, plain);
      p.signal.signal.throwIfAborted();
      if (!current()) return;
      await this.host.send(p.peer, index, {
        to: out.digest,
        envelope: out.envelope,
        capsule: EMPTY,
        body,
      });
      if (tag === START && encoder && !p.signal.signal.aborted && current()) {
        encoder.startIndex = index;
        this.changed();
      }
    });
    out.writes = write.catch(() => {});
    return write;
  }
  private async ack(p: Pair, preferenceChanged = false) {
    const incoming = p.incoming,
      outgoing = p.outgoing;
    const on = this.listening(p.kind, p.peer);
    const tag =
      !on && this.declinedByKind[p.kind].has(p.peer)
        ? DECLINE
        : on
          ? ACK
          : ACK_PAUSED;
    if (
      !incoming ||
      !outgoing ||
      (!preferenceChanged &&
        Date.now() - p.lastAck < 500 &&
        p.lastAckKind === tag)
    )
      return;
    p.lastAck = Date.now();
    await this.send(p, tag, Uint8Array.fromHex(incoming.envelope));
    if (p.incoming === incoming && p.outgoing === outgoing) p.lastAckKind = tag;
  }
  private requestRestart(p: Pair) {
    if (
      p.signal.signal.aborted ||
      !p.outgoing?.confirmed ||
      !this.receiving(p.kind, p.peer)
    )
      return;
    const now = Date.now();
    if (
      p.lastRequestedRestart !== undefined &&
      now - p.lastRequestedRestart < 1000
    )
      return;
    p.lastRequestedRestart = now;
    void this.send(p, RESTART).catch(() => {});
  }
  /** Called after the room's existing membership, author, forwarding and recipient checks. */
  async receive(author: string, index: number, part: SealedPart) {
    if (
      this.closed ||
      this.native.has(author) ||
      !this.reachable.includes(author) ||
      part.body.length > MAX_LIVE_CHUNK + 32
    )
      return;
    if (index === 0) {
      await this.receiveOffer(author, part);
      return;
    }
    if (part.capsule.length || index < 1 || index > 4096) return;
    const p = callKinds
      .map((kind) => this.pairs.get(author + "/" + kind))
      .find((pair) => pair?.incoming?.envelope === part.envelope);
    const remote = p?.incoming;
    if (!p || !remote || index <= remote.last) return;
    const plain = await remote.key.open(index, part.body);
    if (
      p.signal.signal.aborted ||
      p.incoming !== remote ||
      index <= remote.last
    )
      return;
    remote.last = index;
    const wireTag = plain[0],
      withLevel = wireTag === VOICE_START || wireTag === VOICE_FRAGMENT;
    if (withLevel && (!remote.voiceLevels || plain.length < 3)) return;
    const tag = withLevel
      ? wireTag === VOICE_START
        ? START
        : FRAGMENT
      : wireTag;
    const data = Uint8Array.from(plain.subarray(withLevel ? 2 : 1));
    if (
      (tag === ACK || tag === ACK_PAUSED || tag === DECLINE) &&
      data.length === 64 &&
      p.outgoing?.envelope === data.toHex()
    ) {
      p.outgoing.confirmed = true;
      p.outgoing.subscribed = tag === ACK;
      p.remoteDeclined = tag === DECLINE && this.tracks.has(p.kind);
      if (p.outgoing.subscribed) this.encode(p);
      else this.stopEncoder(p);
      this.changed();
    } else if (
      (tag === PLAYING || tag === NOT_PLAYING) &&
      data.length === 66 &&
      p.outgoing?.confirmed &&
      p.outgoing.subscribed &&
      p.outgoing.envelope === data.subarray(0, 64).toHex() &&
      p.encoder?.startIndex === new DataView(data.buffer).getUint16(64)
    ) {
      this.updatePlaying(
        p.encoder,
        tag === PLAYING ? Date.now() + 3 * RETRY_MS : undefined,
      );
    } else if (tag === BYE && !data.length) {
      this.stopMedia(p);
      p.incoming = undefined;
      p.remoteDeclined = false;
      p.outgoing?.key.wipe();
      p.outgoing = undefined;
      this.listenersByKind[p.kind].delete(author);
      this.declinedByKind[p.kind].delete(author);
      // Retain the last signed offer time until departure so a delayed hello
      // cannot redisplay an invitation the sharer already ended.
      this.sync();
      this.changed();
    } else if (
      tag === RESTART &&
      !data.length &&
      p.outgoing?.confirmed &&
      Date.now() - p.lastRestart > 1000
    ) {
      p.lastRestart = Date.now();
      this.stopEncoder(p);
      this.encode(p);
    } else if (
      (tag === START || tag === FRAGMENT) &&
      data.length &&
      p.outgoing?.confirmed &&
      this.listening(p.kind, p.peer)
    ) {
      if (tag === FRAGMENT && !p.playback) {
        this.requestRestart(p);
        return;
      }
      if (tag === START) {
        p.playback?.close();
        p.playbackStart = index;
        p.lastPlayingReport = undefined;
        const player = new CallPlayback(
          remote.mime,
          () => {
            if (p.playback !== player) return;
            // A receive-side decoder failure must leave this member's outgoing media running.
            this.stopPlayback(p);
            this.requestRestart(p);
          },
          () => {
            if (p.playback === player) this.requestRestart(p);
          },
        );
        p.playback = player;
        this.changed();
      }
      p.playback?.push(data, withLevel ? plain[1] / 255 : undefined);
    }
  }
  private async receiveOffer(author: string, part: SealedPart) {
    if (!part.capsule.length || part.body.length > 64 * 1024) return;
    const already = callKinds
      .map((k) => this.pairs.get(author + "/" + k))
      .find((p) => p?.incoming?.envelope === part.envelope);
    if (already) {
      await this.ack(already);
      return;
    }
    const session = await this.host.envelopes(),
      key = await session?.openKey(author, part.envelope, part.capsule);
    if (!key || key === "unknown") return;
    const wire: unknown = JSON.parse(
      decoder.decode(await key.open(0, part.body)),
    );
    if (!Array.isArray(wire) || wire.length !== 4) return;
    const [kind, time, mimes, sig] = wire;
    if (
      !callKinds.includes(kind) ||
      !Number.isSafeInteger(time) ||
      Math.abs(Date.now() - time) > 120_000 ||
      !Array.isArray(mimes) ||
      mimes.length > 4 ||
      !mimes.every((x) => typeof x === "string" && x.length <= 80) ||
      typeof sig !== "string"
    )
      return;
    const existing = this.pairs.get(author + "/" + kind),
      mime = callFormats(kind).find((m) => mimes.includes(m));
    if (!mime || (existing && existing.newestOffer >= time)) return;
    await verifyRollingSignature(
      author,
      helloBytes(
        this.host.groupId,
        author,
        this.host.signer.identity,
        part.envelope,
        kind,
        time,
        mimes,
      ),
      sig,
    );
    if (
      this.closed ||
      !this.reachable.includes(author) ||
      this.native.has(author) ||
      existing?.signal.signal.aborted
    )
      return;
    const p = this.pair(author, kind);
    if (p.newestOffer >= time) return;
    this.stopMedia(p);
    p.newestOffer = time;
    const sharing = !mimes.includes(LISTEN_ONLY);
    // A sharer that only moved to a fresh envelope stays declined.
    if (sharing && !p.incoming?.sharing)
      this.declinedByKind[p.kind].delete(author);
    p.incoming = {
      sharing,
      envelope: part.envelope,
      key,
      mime,
      last: 0,
      voiceLevels: kind === "audio" && mimes.includes(VOICE_LEVEL_FORMAT),
    };
    p.lastAck = 0;
    p.lastAckKind = undefined;
    p.remoteDeclined = false;
    if (p.outgoing) p.outgoing.confirmed = false;
    this.changed();
    if (
      this.tracks.has(kind) ||
      this.listening(kind, author) ||
      this.declinedByKind[p.kind].has(author)
    )
      void this.offer(p, true);
    void this.ack(p).catch(() => {});
  }
  private encode(p: Pair) {
    const track = this.tracks.get(p.kind),
      rx = p.incoming;
    if (
      !track ||
      !rx ||
      !p.outgoing?.confirmed ||
      !p.outgoing.subscribed ||
      p.encoder ||
      p.signal.signal.aborted
    )
      return;
    const encoder: CallEncoder = {};
    p.encoder = encoder;
    try {
      const stop = encodeCall(
        track,
        rx.mime,
        (first, b, level) =>
          this.send(p, first ? START : FRAGMENT, b, encoder, level),
        () => {
          if (p.encoder === encoder) this.stopEncoder(p);
        },
        rx.voiceLevels ? () => this.voiceMeter?.level() : undefined,
      );
      if (p.encoder === encoder) encoder.stop = stop;
      else stop();
    } catch {
      if (p.encoder === encoder) this.stopEncoder(p);
    }
  }
  private stopEncoder(p: Pair) {
    const encoder = p.encoder;
    p.encoder = undefined;
    encoder?.stop?.();
    if (encoder?.startIndex !== undefined) this.changed();
  }
  private stopMedia(p: Pair) {
    this.stopEncoder(p);
    this.stopPlayback(p);
  }
  private stopPlayback(p: Pair) {
    p.playbackStart = undefined;
    p.lastPlayingReport = undefined;
    if (p.playback) {
      p.playback.close();
      p.playback = undefined;
      this.changed();
    }
  }
  /** This direction's envelope has nearly used its indices. Replace it
   * alone and say no goodbye: the peer keeps its choice to hear this member,
   * and its own direction goes on under the envelope it already has. */
  private roll(p: Pair) {
    const out = p.outgoing;
    if (!out) return;
    this.stopEncoder(p);
    p.outgoing = undefined;
    p.lastAck = 0;
    p.lastAckKind = undefined;
    // A write still queued sees the envelope is no longer current and stops.
    void out.writes.finally(() => out.key.wipe());
    void this.offer(p, true);
  }
  private drop(p: Pair, announce = false) {
    this.pairs.delete(p.peer + "/" + p.kind);
    this.stopMedia(p);
    const out = p.outgoing;
    // Stop local capture/playback synchronously; allow only a final, separately sealed goodbye.
    p.signal.abort();
    if (out && announce) {
      const index = out.next++;
      void out.key
        .seal(index, Uint8Array.of(BYE))
        .then((body) =>
          this.host.send(p.peer, index, {
            to: out.digest,
            envelope: out.envelope,
            capsule: EMPTY,
            body,
          }),
        )
        .catch(() => {})
        .finally(() => out.key.wipe());
    } else out?.key.wipe();
    if (p.incoming?.sharing) this.changed();
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.pending.clear();
    for (const pair of this.native.values()) {
      pair.audio.close();
      pair.video.close();
    }
    this.native.clear();
    this.voiceMeter?.close();
    this.voiceMeter = undefined;
    for (const t of this.tracks.values()) t.stop();
    this.tracks.clear();
    for (const p of this.pairs.values()) this.drop(p);
    clearInterval(this.timer);
    this.timer = undefined;
    this.reachable = [];
    this.changed();
  }
}
