import { randomUuidV4, isUuidV4 } from "../../utils/correlationId";
import { RECONNECT_RESUME_TIMEOUT_MS } from "../../utils/constants";
import {
  directIceConfiguration,
  hasRelayCandidate,
} from "../../utils/directIce";
import { reportIceStats, selectedIcePair } from "../../utils/iceObservation";
import { parseFingerprintFromSdp } from "../../utils/sdpFingerprint";
import {
  readRelayGrant,
  RelayRefusal,
  type RelayIssuer,
} from "../../utils/relayIssuer";
import type { TurnCredentials } from "../../utils/interfaces";
import type { RelayObservation } from "../../utils/roomConnectionObservation";
import {
  isBoundedDescription,
  isBoundedIceCandidate,
} from "../../utils/signalingBounds";

export const RELAY_CONTROL_CHANNEL = "p2party/ice-restart/v1";
export const MAX_HOSTED_RELAY_FILE_BYTES = 1024 * 1024;
export class DirectConnectionRequiredError extends Error {
  readonly code = "direct-connection-required";
  constructor() {
    super("This file is waiting for a direct connection");
    this.name = "DirectConnectionRequiredError";
  }
}

type SignalFrame =
  | { description: RTCSessionDescriptionInit }
  | { candidate: RTCIceCandidateInit };
type PathOptions = {
  issuer: () => RelayIssuer;
  authenticated: () => boolean;
  transferActive?: () => boolean;
  initiator: boolean;
  onDirectDelivery?: () => void;
  incomingSignal: (frame: SignalFrame) => Promise<void>;
  observe: (stage: RelayObservation["stage"], reason?: string) => void;
};

/** One direct-first edge. Only its session-bound SCTP channel carries a direct
 * upgrade offer, its answer, its candidates and its direct-delivery challenge. */
export class DirectFirstRelay {
  #stop = new AbortController();
  #attempted = false;
  #allowRelay = false;
  #requesting = false;
  #applied = false;
  #appliedServers?: RTCIceServer[];
  #directTransfers = 0;
  #retry = 0;
  #timer?: ReturnType<typeof setTimeout>;
  #initialRetry?: ReturnType<typeof setTimeout>;
  #originalOfferer?: boolean;
  #lastPromotion = -Infinity;
  #idleAfter = 0;
  #lastTransferActivity = -Infinity;
  #promotionDeferred = false;
  #retryCheck?: string;
  #peerRetryCheck?: string;
  #peerRetryTimer?: ReturnType<typeof setTimeout>;
  #deliveryTimer?: ReturnType<typeof setInterval>;
  #grant?: TurnCredentials;
  #grantIssuer?: RelayIssuer;
  #returnAfter = 0;
  #sawRelay = false;
  #testingDirect = false;
  #repairOverSocket = false;
  #issuedAt = 0;
  #returning = false;
  #probe?: { nonce: string; pair: string };
  #control?: RTCDataChannel;
  #direct: RTCConfiguration;
  #custom: RTCIceServer[];
  #remoteCustom = false;
  constructor(
    private pc: RTCPeerConnection,
    private options: PathOptions,
    caller: RTCConfiguration,
  ) {
    this.#direct = directIceConfiguration(caller);
    this.#custom = (caller.iceServers ?? []).flatMap((server) => {
      const urls = (
        Array.isArray(server.urls) ? server.urls : [server.urls]
      ).filter((url) => /^turns?:/i.test(url));
      return urls.length ? [{ ...server, urls }] : [];
    });
    const changed = () => {
      if (pc.signalingState === "closed") {
        this.stop();
        return;
      }
      if (pc.currentLocalDescription && this.#originalOfferer === undefined)
        this.#originalOfferer = pc.currentLocalDescription.type === "offer";
      if (!this.connected) this.#probe = undefined;
      if (this.connected) {
        clearTimeout(this.#initialRetry);
        this.#repairOverSocket = false;
        if (!this.#attempted) {
          clearTimeout(this.#timer);
          this.#timer = undefined;
        }
      }
      if (
        pc.iceConnectionState === "failed" &&
        this.#testingDirect &&
        this.#allowRelay
      ) {
        this.restoreWorkingRelay();
        return;
      }
      if (pc.iceConnectionState === "failed" && !this.#attempted) {
        void this.fallback();
      } else if (
        pc.iceConnectionState === "checking" ||
        (pc.localDescription && pc.remoteDescription)
      ) {
        this.armDirectAttempt();
      }
    };
    pc.addEventListener("iceconnectionstatechange", changed, {
      signal: this.#stop.signal,
    });
    pc.addEventListener("signalingstatechange", changed, {
      signal: this.#stop.signal,
    });
    globalThis.addEventListener?.("online", () => this.networkChanged(), {
      signal: this.#stop.signal,
    });
    const network = (
      globalThis.navigator as Navigator & { connection?: EventTarget }
    )?.connection;
    network?.addEventListener("change", () => this.networkChanged(), {
      signal: this.#stop.signal,
    });
    changed();
  }
  get acceptsRelay() {
    return this.#allowRelay;
  }
  useSignalingForAnswer() {
    if (this.#control) this.#repairOverSocket = true;
  }
  updateDirectConfiguration(config: RTCConfiguration) {
    this.#direct = directIceConfiguration(config);
    return [
      ...(this.#direct.iceServers ?? []),
      ...(this.#appliedServers ?? []),
    ];
  }
  get requesting() {
    return this.#requesting;
  }
  transferActivity() {
    this.#lastTransferActivity = performance.now();
  }
  transferEnded() {
    // Let the next queued message open its channel following a receipt before
    // disturbing the working SCTP path with a directly negotiated ICE retry.
    this.#idleAfter = performance.now() + 2000;
    if (this.#promotionDeferred && !this.closed && this.#allowRelay)
      this.schedulePromotion(2000);
    if (this.#peerRetryCheck) this.answerRetryCheck(this.#peerRetryCheck);
  }
  private get offersRestarts() {
    return this.#originalOfferer ?? this.options.initiator;
  }
  /** Configuration changes and candidate repair use the same offer owner as
   * scheduled retries. A late restart must preserve an established DTLS role. */
  restartAfterConfigurationChange() {
    if (this.closed || this.#requesting || this.pc.signalingState !== "stable")
      return;
    if (this.controlOpen && this.#allowRelay) this.networkChanged();
    else if (this.offersRestarts) this.pc.restartIce();
    else if (this.controlOpen) this.requestPeerRetry();
  }
  /** Check hosted-relay limits before creating a message-specific stream. */
  admitPayload(totalBytes: number): "either" | "direct" {
    if (
      (this.#custom.length && this.#remoteCustom) ||
      totalBytes <= MAX_HOSTED_RELAY_FILE_BYTES
    )
      return "either";
    if (this.#allowRelay) throw new DirectConnectionRequiredError();
    return "direct";
  }
  /** Keep this ICE generation direct through the peer's final delivery receipt.
   * A lost final receipt leaves the generation direct until teardown. */
  reservePayload(totalBytes: number) {
    if (this.admitPayload(totalBytes) !== "direct") return;
    this.#directTransfers++;
    return () => {
      this.#directTransfers--;
    };
  }
  reportFailure() {
    if (this.#applied) this.options.observe("relay-failed");
  }
  get controlOpen() {
    return (
      !this.#repairOverSocket &&
      this.#control?.readyState === "open" &&
      this.options.authenticated()
    );
  }
  get connected() {
    return (
      this.pc.iceConnectionState === "connected" ||
      this.pc.iceConnectionState === "completed"
    );
  }
  get closed() {
    return this.#stop.signal.aborted || this.pc.signalingState === "closed";
  }

  private armDirectAttempt() {
    if (this.closed || this.#attempted || this.#timer || this.connected) return;
    this.#timer = setTimeout(() => {
      this.#timer = undefined;
      void this.fallback(true);
    }, 8000);
  }
  async fallback(directTimedOut = false) {
    if (
      this.closed ||
      this.#attempted ||
      this.connected ||
      this.#directTransfers ||
      (!directTimedOut && this.pc.iceConnectionState !== "failed")
    )
      return;
    this.#attempted = true;
    this.#allowRelay = true;
    this.#requesting = true;
    clearTimeout(this.#timer);
    this.#timer = undefined;
    try {
      let servers: RTCIceServer[] = this.#custom;
      if (!servers.length) {
        this.options.observe("relay-requested");
        this.#grantIssuer = this.options.issuer();
        const handle = await this.#grantIssuer.requestRelay({
          signal: this.#stop.signal,
        });
        servers = [readRelayGrant(handle)];
        // HTTP issuers bind a return to the exact handle they supplied. Only
        // the validated ICE configuration copy belongs in RTCPeerConnection.
        this.#grant = handle;
        this.#issuedAt = performance.now();
      }
      if (this.closed) {
        this.returnAbandonedGrant();
        return;
      }
      this.options.observe("relay-granted");
      if (!this.#allowRelay) {
        await this.returnSlot();
        return;
      }
      if (!this.connected) {
        this.#repairOverSocket = true;
        this.#appliedServers = servers;
        this.pc.setConfiguration({
          ...this.pc.getConfiguration(),
          iceServers: [...(this.#direct.iceServers ?? []), ...servers],
        });
        this.#applied = true;
        this.startRelayNegotiation();
      }
      this.authenticated();
    } catch (error) {
      if (!this.closed)
        this.options.observe(
          "relay-refused",
          error instanceof RelayRefusal ? error.code : "unavailable",
        );
      // The other endpoint may already hold a usable grant of its own.
      if (!this.closed && !this.connected) this.startRelayNegotiation();
    } finally {
      this.#requesting = false;
    }
  }
  private startRelayNegotiation() {
    if (!this.offersRestarts) return;
    // Keep the offer/answer roles that established this DTLS association.
    // The answerer stages its own TURN configuration. If it was still
    // solving admission when our offer arrived, a later offer gathers it
    // without waiting inside the signaling socket's serialized receive queue.
    const retry = (index: number) => {
      if (this.closed || this.connected || !this.#allowRelay) return;
      if (this.pc.signalingState === "stable") this.pc.restartIce();
      const delay = [5000, 15000, 30000][index];
      if (delay !== undefined && !this.closed && !this.connected)
        this.#initialRetry = setTimeout(() => retry(index + 1), delay);
    };
    clearTimeout(this.#initialRetry);
    retry(0);
  }
  authenticated() {
    if (!this.options.authenticated() || !this.#allowRelay || this.closed)
      return;
    if (this.options.initiator && !this.#control)
      this.acceptControl(this.pc.createDataChannel(RELAY_CONTROL_CHANNEL));
    if (this.#custom.length && this.controlOpen)
      this.#control!.send(JSON.stringify({ customRelayOnly: true }));
    if (!this.#deliveryTimer) {
      this.#deliveryTimer = setInterval(() => {
        void this.proveDelivery();
      }, 1000);
      if (this.offersRestarts) this.schedulePromotion();
    }
  }
  acceptControl(channel: RTCDataChannel) {
    if (
      channel.label !== RELAY_CONTROL_CHANNEL ||
      this.closed ||
      this.#control
    ) {
      channel.close();
      return;
    }
    this.#control = channel;
    // Applying a description and the following trickled candidate must stay in
    // wire order. Drop a misbehaving peer's control channel on queue overflow.
    let tail = Promise.resolve(),
      pending = 0;
    channel.addEventListener(
      "message",
      (ev) => {
        if (
          typeof ev.data !== "string" ||
          ev.data.length > 64 * 1024 ||
          ++pending > 64
        ) {
          channel.close();
          return;
        }
        const text = ev.data;
        tail = tail
          .then(async () => {
            if (this.#control === channel && this.controlOpen)
              await this.controlMessage(JSON.parse(text));
          })
          .catch(() => channel.close())
          .finally(() => pending--);
      },
      { signal: this.#stop.signal },
    );
    channel.addEventListener(
      "close",
      () => {
        if (this.#control === channel) {
          this.#control = undefined;
          this.#remoteCustom = false;
          this.#retryCheck = this.#peerRetryCheck = undefined;
          clearTimeout(this.#peerRetryTimer);
        }
      },
      { signal: this.#stop.signal },
    );
    channel.addEventListener(
      "open",
      () => {
        this.authenticated();
        void this.proveDelivery();
      },
      { signal: this.#stop.signal },
    );
  }
  sendSignal(frame: SignalFrame) {
    if (!this.controlOpen) return false;
    this.#control!.send(JSON.stringify(frame));
    return true;
  }
  private async directPair() {
    if (!this.connected || !this.controlOpen) return;
    const stats = await this.pc.getStats();
    reportIceStats(this.pc, stats);
    const pair = selectedIcePair(stats);
    if (pair && (pair.localType === "relay" || pair.remoteType === "relay"))
      this.#sawRelay = true;
    if (
      pair &&
      pair.localType !== "relay" &&
      pair.remoteType !== "relay" &&
      this.controlOpen &&
      this.connected
    )
      return pair.id;
    return undefined;
  }
  private async controlMessage(frame: Record<string, unknown>) {
    if (!frame || typeof frame !== "object" || Object.keys(frame).length !== 1)
      return;
    if (frame.retryDirect === true) {
      if (this.offersRestarts) this.promote(true);
    } else if (
      typeof frame.checkRetry === "string" &&
      isUuidV4(frame.checkRetry)
    ) {
      if (!this.offersRestarts) this.answerRetryCheck(frame.checkRetry);
    } else if (
      typeof frame.readyRetry === "string" &&
      frame.readyRetry === this.#retryCheck
    ) {
      this.#retryCheck = undefined;
      if (
        this.deferForTransfer() ||
        !this.offersRestarts ||
        this.pc.signalingState !== "stable"
      )
        return;
      this.#lastPromotion = performance.now();
      try {
        if (this.#allowRelay) this.prepareRetry();
        this.pc.restartIce();
      } catch {
        /* A transport changing state can retry on its next timer. */
      }
    } else if (frame.customRelayOnly === true) {
      // Only a pair whose two endpoints exclusively use caller-operated TURN
      // may send a large file on a relay. A mixed pair can spend a hosted grant.
      this.#remoteCustom = true;
    } else if (typeof frame.ping === "string" && isUuidV4(frame.ping)) {
      if (await this.directPair())
        this.#control?.send(JSON.stringify({ ack: frame.ping }));
    } else if (
      typeof frame.ack === "string" &&
      this.#probe?.nonce === frame.ack
    ) {
      const probe = this.#probe;
      const currentPair = await this.directPair();
      if (this.#probe !== probe) return;
      this.#probe = undefined;
      if (probe.pair !== currentPair) return;
      if (this.#allowRelay) {
        this.pc.setConfiguration({
          ...this.pc.getConfiguration(),
          iceServers: this.#direct.iceServers,
        });
        this.#allowRelay = false;
        this.#testingDirect = false;
        this.#appliedServers = undefined;
        if (this.#sawRelay) this.options.observe("path-upgraded");
        this.options.onDirectDelivery?.();
      }
      await this.returnSlot();
    } else if (
      frame.description &&
      isBoundedDescription(frame.description as RTCSessionDescriptionInit)
    ) {
      const description = frame.description as RTCSessionDescriptionInit;
      const bound = this.pc.remoteDescription?.sdp;
      if (
        !bound ||
        !description.sdp ||
        (!this.#allowRelay && hasRelayCandidate(description.sdp)) ||
        (description.type !== "offer" && description.type !== "answer")
      )
        return;
      const currentFingerprint = parseFingerprintFromSdp(bound);
      if (
        !parseFingerprintFromSdp(description.sdp).every(
          (byte, i) => byte === currentFingerprint[i],
        )
      )
        return;
      if (description.type === "offer" && this.#allowRelay) {
        this.prepareRetry();
      }
      await this.options.incomingSignal({ description });
    } else if (
      frame.candidate &&
      isBoundedIceCandidate(frame.candidate as RTCIceCandidateInit) &&
      (this.#allowRelay ||
        !hasRelayCandidate(
          (frame.candidate as RTCIceCandidateInit).candidate ?? "",
        ))
    ) {
      await this.options.incomingSignal({
        candidate: frame.candidate as RTCIceCandidateInit,
      });
    }
  }
  private async proveDelivery() {
    if (!this.#allowRelay) {
      await this.returnSlot();
      return;
    }
    try {
      const pair = await this.directPair();
      if (!pair) {
        this.#probe = undefined;
        return;
      }
      if (!this.#probe || this.#probe.pair !== pair)
        this.#probe = { pair, nonce: randomUuidV4() };
      this.#control?.send(JSON.stringify({ ping: this.#probe.nonce }));
    } catch {
      /* Wait for another authenticated, selected pair. */
    }
  }
  private async returnSlot() {
    if (
      this.#returning ||
      this.closed ||
      performance.now() < this.#returnAfter ||
      (this.#requesting && !this.#grant)
    )
      return;
    this.#returning = true;
    try {
      if (this.#grant && this.#grantIssuer)
        await this.#grantIssuer.returnRelay(this.#grant, {
          signal: this.#stop.signal,
        });
      this.#grant = undefined;
      this.#grantIssuer = undefined;
      this.#sawRelay = false;
      this.#applied = false;
      clearInterval(this.#deliveryTimer);
      clearTimeout(this.#timer);
      this.#deliveryTimer = undefined;
      this.#timer = undefined;
      this.#attempted = false;
      this.#retry = 0;
      this.#promotionDeferred = false;
      this.#retryCheck = undefined;
    } catch {
      this.#returnAfter = performance.now() + 5000;
    } finally {
      this.#returning = false;
    }
  }
  private schedulePromotion(delay?: number) {
    clearTimeout(this.#timer);
    this.#timer = setTimeout(
      () => {
        this.#timer = undefined;
        this.promote();
        if (this.#allowRelay && !this.closed && !this.#promotionDeferred)
          this.schedulePromotion();
      },
      delay ?? [5000, 30000, 120000][Math.min(this.#retry++, 2)],
    );
  }
  private networkChanged() {
    if (!this.controlOpen || !this.#allowRelay || this.closed) return;
    if (this.offersRestarts) this.promote();
    else this.requestPeerRetry();
  }
  private requestPeerRetry() {
    if (performance.now() - this.#lastPromotion >= 5000) {
      this.#lastPromotion = performance.now();
      this.#control!.send(JSON.stringify({ retryDirect: true }));
    }
  }
  private transferDelay() {
    if (!this.#allowRelay) return 0;
    // Either browser can have a connecting SCTP stream that its peer has not
    // seen. A silent stream can delay the retry for only one opening budget.
    const now = performance.now();
    return Math.max(
      0,
      this.#idleAfter - now,
      this.options.transferActive?.()
        ? this.#lastTransferActivity + RECONNECT_RESUME_TIMEOUT_MS - now
        : 0,
    );
  }
  private answerRetryCheck(check: string) {
    clearTimeout(this.#peerRetryTimer);
    if (!this.controlOpen || this.closed) return;
    this.#peerRetryCheck = check;
    const delay = this.transferDelay();
    if (delay > 0) {
      this.#peerRetryTimer = setTimeout(
        () => this.answerRetryCheck(check),
        delay,
      );
      return;
    }
    this.#peerRetryCheck = undefined;
    this.#control!.send(JSON.stringify({ readyRetry: check }));
  }
  private deferForTransfer() {
    const delay = this.transferDelay();
    if (delay > 0) {
      this.#promotionDeferred = true;
      this.schedulePromotion(delay);
      return true;
    }
    this.#promotionDeferred = false;
    return false;
  }
  private promote(peerRequested = false) {
    if (
      !this.controlOpen ||
      (!this.#allowRelay && !peerRequested) ||
      this.closed ||
      this.pc.signalingState !== "stable" ||
      this.deferForTransfer() ||
      performance.now() - this.#lastPromotion < 5000
    )
      return;
    try {
      this.#lastPromotion = performance.now();
      this.#retryCheck ??= randomUuidV4();
      this.#control!.send(JSON.stringify({ checkRetry: this.#retryCheck }));
    } catch {
      /* The next scheduled direct attempt keeps the current session. */
    }
  }
  private availableRelays() {
    return this.#grant && performance.now() - this.#issuedAt < 900000
      ? [this.#grant]
      : this.#custom;
  }
  private prepareRetry() {
    // Firefox drops the live SCTP path when a STUN-only restart fails. Gather
    // direct candidates again with the same grant available to this generation.
    // Both endpoints remove TURN after the selected direct pair delivers data.
    this.#appliedServers = this.availableRelays();
    this.pc.setConfiguration({
      ...this.pc.getConfiguration(),
      iceServers: [...(this.#direct.iceServers ?? []), ...this.#appliedServers],
    });
    this.#testingDirect = true;
  }
  private restoreWorkingRelay() {
    this.#testingDirect = false;
    const servers = this.availableRelays();
    if (!servers.length || this.closed) return;
    try {
      // Some engines retire the last working pair when the restart fails.
      // The room's existing introduction socket can recover that same grant.
      this.#repairOverSocket = true;
      this.#appliedServers = servers;
      this.pc.setConfiguration({
        ...this.pc.getConfiguration(),
        iceServers: [...(this.#direct.iceServers ?? []), ...servers],
      });
      this.startRelayNegotiation();
    } catch {
      /* The ordinary transport failure path handles a closed PC. */
    }
  }
  private returnAbandonedGrant() {
    if (!this.#grant || !this.#grantIssuer) return;
    const grant = this.#grant;
    const issuer = this.#grantIssuer;
    this.#grant = undefined;
    this.#grantIssuer = undefined;
    // The closed transport cannot consume this reservation again. Its
    // cancellation signal must not also cancel the issuer's release request.
    void issuer.returnRelay(grant).catch(() => {
      /* An unreachable issuer enforces the original expiry. */
    });
  }
  stop() {
    if (this.#stop.signal.aborted) return;
    this.#stop.abort();
    clearTimeout(this.#timer);
    clearTimeout(this.#initialRetry);
    clearTimeout(this.#peerRetryTimer);
    clearInterval(this.#deliveryTimer);
    this.#control?.close();
    this.returnAbandonedGrant();
  }
}
