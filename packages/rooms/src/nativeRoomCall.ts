import {
  RoomFrameCrypto,
  makeFrameKey,
  readFrameKey,
  type CallEnvelopes,
} from "./roomFrameCrypto";
import { hasRelayCandidate, throughRelay } from "@p2party/net";
import type { DynamicFrame } from "./dynamicGroupWire";
import type { DynamicGroupLink } from "./dynamicGroupLink";
import type { RoomCallKind } from "./roomCallMedia";
import { RoomVideoQuality } from "./roomVideoQuality";
import {
  certificateFingerprint,
  gatherLinkCandidates,
} from "./volunteerChannels";
import { VOLUNTEER_MAX_SDP } from "./volunteerLimits";

export function supportsNativeRoomMedia() {
  return (
    typeof globalThis.Worker === "function" &&
    typeof globalThis.RTCRtpScriptTransform === "function" &&
    typeof globalThis.RTCPeerConnection?.prototype.addTransceiver ===
      "function" &&
    typeof globalThis.RTCRtpSender?.prototype.replaceTrack === "function"
  );
}

function selectRoomCodec(tr: RTCRtpTransceiver, kind: RoomCallKind) {
  // A packetizer may parse codec-specific headers. The encrypted-frame path
  // is exercised with Opus and VP8, including on physical Safari.
  const codec = kind === "audio" ? "audio/opus" : "video/vp8";
  const available = RTCRtpSender.getCapabilities(kind)?.codecs ?? [];
  const media = available.filter((c) => c.mimeType.toLowerCase() === codec);
  if (!media.length) throw Error("No compatible encrypted media codec.");
  const repair = available.filter(
    (c) => kind === "video" && c.mimeType.toLowerCase() === "video/rtx",
  );
  tr.setCodecPreferences([...media, ...repair]);
}

interface Host {
  edge: DynamicGroupLink;
  envelopes: CallEnvelopes;
  kind: RoomCallKind;
  offerer: boolean;
  relayAddresses: () => ReadonlySet<string>;
  speech: () => boolean;
  speechImpaired: () => boolean;
  changed: () => void;
  fallback: () => void;
}

export function preferAudioPacketTime(sdp: string): string {
  return sdp.replace(
    /^(m=audio[^\r\n]*)(\r?\n)/m,
    (_line, media: string, newline: string) =>
      `${media}${newline}a=ptime:10${newline}`,
  );
}

// Signal on the authenticated room link. A new capture or room link invalidates all earlier SDP and receipts.
export class NativeRoomCall {
  private local = 0;
  private remote = 0;
  private track?: MediaStreamTrack;
  private receive = false;
  private remoteReceive = false;
  private remoteOn = false;
  private cipher?: RoomFrameCrypto;
  private pc?: RTCPeerConnection;
  private sender?: RTCRtpSender;
  private receiver?: RTCRtpReceiver;
  private inbound?: MediaStream;
  private pending: Promise<void> = Promise.resolve();
  private life?: AbortController;
  private timer?: ReturnType<typeof setInterval>;
  private quality = new RoomVideoQuality();
  private remotePaused = false;
  private playingUntil = 0;
  private reported = 0;
  private lastReport = -1;
  private impairedUntil = 0;
  private sampling = false;
  private ended = false;
  private connected = false;
  private capabilitiesApplied = false;
  private disconnectedSince = 0;
  private declined = false;
  private remoteDeclined = false;
  constructor(private readonly host: Host) {}
  get sending() {
    return (
      this.connected &&
      !!this.track &&
      this.remoteReceive &&
      this.quality.encoding.active
    );
  }
  get playing() {
    return this.sending && this.playingUntil > Date.now();
  }
  get impaired() {
    return this.impairedUntil > Date.now();
  }
  get offered() {
    return this.remoteOn;
  }
  get declinedByRemote() {
    return !!this.track && this.remoteDeclined;
  }
  private get canConnect() {
    return (
      (!!this.track && this.remoteReceive) || (this.receive && this.remoteOn)
    );
  }
  get stream() {
    if (!this.inbound || !this.receive || !this.remoteOn) return;
    return {
      peer: this.host.edge.peer!.identity,
      kind: this.host.kind,
      url: this.inbound.id,
      mediaStream: this.inbound,
      paused: this.remotePaused,
    };
  }
  level() {
    return this.receive
      ? this.receiver?.getSynchronizationSources?.()[0]?.audioLevel
      : undefined;
  }
  private send(action: string, fields: Record<string, unknown> = {}) {
    return this.host.edge.send({
      kind: "room-media",
      medium: this.host.kind,
      action,
      epoch: this.local,
      forEpoch: this.remote,
      ...fields,
    });
  }
  private announcedAt = 0;
  private announce() {
    this.announcedAt = Date.now();
    void this.send("state", {
      on: !!this.track,
      receive: this.receive,
      listenOnly: !this.track && this.receive,
      ...(this.declined ? { declined: true } : {}),
    }).catch(() => {});
  }
  decline() {
    if (
      this.ended ||
      !this.remoteOn ||
      this.track ||
      this.receive ||
      this.declined
    )
      return;
    this.declined = true;
    this.local++;
    this.announce();
  }
  update(track: MediaStreamTrack | undefined, receive: boolean) {
    if (this.ended || (track === this.track && receive === this.receive))
      return;
    const changedCapture = this.track !== track;
    const changedParticipation =
      (!!this.track || this.receive) !== (!!track || receive);
    if (track || receive) this.declined = false;
    if (changedCapture || changedParticipation) {
      this.reset();
      this.local++;
    }
    this.track = track;
    this.receive = receive;
    if (this.inbound)
      for (const t of this.inbound.getTracks()) t.enabled = receive;
    if (this.local > 0) this.announce();
    if (!this.canConnect && this.pc) this.reset();
    if (track || receive) {
      this.timer ??= setInterval(() => {
        if (!this.pc && Date.now() - this.announcedAt >= 4000) this.announce();
        else void this.sample().catch(() => {});
      }, 1000);
      this.start();
    } else {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }
  report(playing: boolean, token: string) {
    if (token !== this.inbound?.id || !this.pc) return;
    const now = Date.now();
    if (
      playing &&
      (!this.receive || this.remotePaused || now - this.reported < 3500)
    )
      return;
    if (!playing && !this.reported) return;
    this.reported = playing ? now : 0;
    void this.send("playing", { playing }).catch(() => {});
  }
  accept(f: DynamicFrame) {
    if (this.ended || !Number.isSafeInteger(f.epoch) || (f.epoch as number) < 1)
      return;
    if (f.action === "state") {
      if (
        typeof f.on !== "boolean" ||
        typeof f.receive !== "boolean" ||
        (f.epoch as number) < this.remote
      )
        return;
      const fresh = this.remote !== f.epoch;
      if (fresh) {
        this.reset();
        if (!f.on) this.declined = false;
      }
      this.remote = f.epoch as number;
      this.remoteOn = f.on;
      this.remoteReceive = f.receive && (f.on || f.listenOnly === true);
      this.remoteDeclined =
        !!this.track && f.declined === true && !f.receive && !f.on;
      if (!this.remoteReceive) this.playingUntil = 0;
      if (fresh && (this.track || this.receive)) this.announce();
      if (!this.canConnect && this.pc) this.reset();
      this.start();
      if (this.pc)
        this.queue(async (pc) => {
          await this.attach(pc);
        });
      this.host.changed();
      return;
    }
    const pc = this.pc;
    if (!pc || f.forEpoch !== this.local || f.epoch !== this.remote) return;
    if (f.action === "playing" && typeof f.playing === "boolean") {
      this.playingUntil = this.sending && f.playing ? Date.now() + 12000 : 0;
      this.host.changed();
    } else if (f.action === "paused" && typeof f.paused === "boolean") {
      this.remotePaused = f.paused;
      this.host.changed();
    } else if (f.action === "offer" || f.action === "answer") {
      const type = this.host.offerer ? "answer" : "offer";
      if (type !== f.action || typeof f.sdp !== "string") return;
      const sdp = f.sdp;
      this.queue(async (current) => {
        if (
          sdp.length > VOLUNTEER_MAX_SDP ||
          !sdp.startsWith("v=0\r\n") ||
          sdp.split(/^m=/m).length !== 2 ||
          !sdp.includes("\r\nm=" + this.host.kind + " ") ||
          !/^m=(?:audio|video) \d+ UDP\/TLS\/RTP\/SAVPF [\d ]+\r?$/m.test(
            sdp,
          ) ||
          certificateFingerprint(sdp) !== this.host.edge.peer?.fingerprint ||
          (!this.host.edge.relayAllowed && hasRelayCandidate(sdp))
        )
          throw Error("Invalid room media description.");
        if (current.remoteDescription) return;
        const key = await readFrameKey(
          this.host.envelopes,
          this.host.edge.peer!.identity,
          f.wrapped,
          this.keyBinding(sdp, false),
        );
        if (current !== this.pc) return;
        this.cipher!.set("receive", key);
        await current.setRemoteDescription({ type, sdp });
        if (type === "offer" && current === this.pc)
          await this.describe(current, "answer");
      });
    }
  }
  private keyBinding(sdp: string, outgoing: boolean) {
    // Bind the wrapped media key to its exact certified description and capture generations.
    return JSON.stringify([
      "p2party/room/encoded-rtp/v1",
      this.host.kind,
      outgoing ? this.local : this.remote,
      outgoing ? this.remote : this.local,
      sdp,
    ]);
  }
  private queue(work: (pc: RTCPeerConnection) => Promise<void>) {
    const pc = this.pc;
    if (!pc) return;
    this.pending = this.pending
      .then(async () => {
        if (this.pc === pc) await work(pc);
      })
      .catch(() => {
        if (this.pc === pc) this.host.fallback();
      });
  }
  private start() {
    if (this.pc || !this.canConnect || !this.remote || !this.local) return;
    try {
      const pc = (this.pc = this.host.edge.link.companion());
      this.life = new AbortController();
      this.disconnectedSince = Date.now();
      pc.onconnectionstatechange = () => {
        if (pc !== this.pc) return;
        this.connected = pc.connectionState === "connected";
        if (this.connected) this.disconnectedSince = 0;
        else this.disconnectedSince ||= Date.now();
        this.host.changed();
      };
      pc.ontrack = ({ receiver, track }) => {
        if (pc !== this.pc || track.kind !== this.host.kind) return;
        if (!this.host.offerer) {
          const tr = pc.getTransceivers().find((t) => t.receiver === receiver);
          if (!tr || !this.cipher) return this.host.fallback();
          this.cipher.bind(tr);
        }
        this.receiver = receiver;
        track.enabled = this.receive;
        this.inbound = new MediaStream([track]);
        this.host.changed();
      };
      this.cipher = new RoomFrameCrypto(() => {
        if (this.pc === pc) this.host.fallback();
      });
      if (this.host.offerer)
        this.queue(async (current) => {
          const tr = current.addTransceiver(this.host.kind, {
            direction: "sendrecv",
          });
          selectRoomCodec(tr, this.host.kind);
          this.cipher!.bind(tr);
          this.sender = tr.sender;
          await this.describe(current, "offer");
        });
    } catch {
      this.host.fallback();
    }
  }
  private async attach(pc: RTCPeerConnection) {
    if (pc !== this.pc || !this.sender) return;
    const track =
      this.remoteReceive && this.quality.encoding.active
        ? this.track
        : undefined;
    if (this.sender.track !== (track ?? null))
      await this.sender.replaceTrack(track ?? null);
  }
  private async describe(pc: RTCPeerConnection, type: "offer" | "answer") {
    const signal = this.life!.signal;
    if (type === "answer") {
      const transceiver = pc.getTransceivers()[0];
      selectRoomCodec(transceiver, this.host.kind);
      transceiver.direction = "sendrecv";
      this.sender = transceiver.sender;
    }
    await this.attach(pc);
    signal.throwIfAborted();
    await pc.setLocalDescription(
      type === "offer" ? await pc.createOffer() : await pc.createAnswer(),
    );
    // Send the useful candidates already gathered in one record. A failed native path
    // returns both ends to the room transport, including its assisted routes.
    await gatherLinkCandidates(
      pc,
      signal,
      this.host.edge.relayAllowed ? 2000 : 1000,
    );
    signal.throwIfAborted();
    let sdp = pc.localDescription!.sdp;
    if (this.host.kind === "audio") sdp = preferAudioPacketTime(sdp);
    const { key, wrapped } = await makeFrameKey(
      this.host.envelopes,
      this.host.edge.peer!.identity,
      signal,
      this.keyBinding(sdp, true),
    );
    signal.throwIfAborted();
    this.cipher!.set("send", key);
    await this.send(type, { sdp, wrapped });
  }
  private async tune(pc: RTCPeerConnection) {
    const sender = this.sender;
    if (!sender || pc !== this.pc) return;
    const params = sender.getParameters();
    if (!params.encodings.length) return;
    const audio = this.host.kind === "audio";
    Object.assign(
      params.encodings[0],
      audio ? { maxBitrate: 32000 } : this.quality.encoding,
    );
    // Browser congestion control remains active even when optional sender limits are unsupported.
    await sender.setParameters(params).catch(() => {});
    await this.attach(pc);
  }
  private async sample() {
    const pc = this.pc;
    if (!pc || this.sampling) return;
    if (this.disconnectedSince && Date.now() - this.disconnectedSince > 12000)
      return this.host.fallback();
    if (!this.connected) return;
    this.sampling = true;
    try {
      const stats = await pc.getStats();
      if (pc !== this.pc) return;
      if (
        !this.host.edge.relayAllowed &&
        throughRelay(stats, this.host.relayAddresses())
      )
        return this.host.fallback();
      let bandwidth: number | undefined,
        impaired = false,
        observed = false;
      let selected: string | undefined;
      stats.forEach((r) => {
        if (r.type === "transport") selected = r.selectedCandidatePairId;
      });
      stats.forEach((r) => {
        if (
          r.type === "candidate-pair" &&
          (r.id === selected ||
            (!selected && r.nominated && r.state === "succeeded"))
        ) {
          if (Number.isFinite(r.availableOutgoingBitrate)) {
            bandwidth = r.availableOutgoingBitrate;
            observed = true;
          }
          if (r.currentRoundTripTime > 0.45) {
            impaired = true;
            observed = true;
          }
        }
        if (
          r.type === "remote-inbound-rtp" &&
          (r.reportsReceived ?? r.timestamp) !== this.lastReport
        ) {
          this.lastReport = r.reportsReceived ?? r.timestamp;
          observed = true;
          impaired ||= r.fractionLost > 0.08 || r.roundTripTime > 0.45;
        }
      });
      if (impaired) this.impairedUntil = Date.now() + 2500;
      const voiceTrouble =
        this.host.kind === "video" && this.host.speechImpaired();
      const active = this.quality.encoding.active;
      const adjusted =
        this.host.kind === "video" &&
        this.quality.sample(
          Date.now(),
          bandwidth,
          impaired || voiceTrouble,
          this.host.speech(),
          observed || voiceTrouble,
        );
      if (adjusted || !this.capabilitiesApplied) {
        this.capabilitiesApplied = true;
        await this.tune(pc);
        if (pc !== this.pc) return;
        if (active !== this.quality.encoding.active) {
          this.playingUntil = 0;
          await this.send("paused", { paused: !this.quality.encoding.active });
          this.host.changed();
        }
      }
      if (this.playingUntil && this.playingUntil <= Date.now()) {
        this.playingUntil = 0;
        this.host.changed();
      }
    } finally {
      this.sampling = false;
    }
  }
  private reset() {
    this.life?.abort();
    const pc = this.pc;
    this.pc = undefined;
    pc?.close();
    this.cipher?.close();
    this.cipher = undefined;
    this.pending = Promise.resolve();
    this.sender = this.receiver = this.inbound = undefined;
    this.quality = new RoomVideoQuality();
    this.capabilitiesApplied =
      this.connected =
      this.remotePaused =
      this.remoteDeclined =
        false;
    this.impairedUntil = this.playingUntil = this.reported = 0;
    this.lastReport = -1;
  }
  close() {
    this.ended = true;
    clearInterval(this.timer);
    this.reset();
  }
}
