import { pairedStoreClock } from "./storeClock";
import {
  observeIceConnection,
  type IceObservation,
} from "../../src/utils/iceObservation";
import { PROTOTYPE_STORE_ROUTES } from "../../src/blindRendezvous/prototype/storeRoutes";
import { directIceConfiguration } from "../../src/utils/directIce";
export { DEFAULT_BLIND_SESSION_POLICY_V1 as trialRoomPolicy } from "../../src/blindRendezvous/roomPolicyV4";
// Both clients use the normal prototype WebRTC and v4 session implementations.
// Only the store HTTP transport is local. Each store signs with its own key.
import {
  loadPrototypeCrypto,
  runBlindRendezvousPrototype,
} from "../../src/blindRendezvous/prototype";
import type { PrototypeRun } from "../../src/blindRendezvous/prototype";
import {
  PROTOTYPE_ROUTE_PREFIX,
  selectPrototypeDeliveryProfile,
  storeFinalizationIntervalMs,
} from "../../src/blindRendezvous/prototype/profile";
import type { PrototypeDeliveryProfileName } from "../../src/blindRendezvous/prototype/profile";
import { PrototypeStoreCore } from "../../src/blindRendezvous/prototype/store/storeCore";
import { MemoryStorePersistence } from "../../src/blindRendezvous/prototype/store/storePersistence";
import { createPrototypeStoreHandler } from "../../src/blindRendezvous/prototype/store/storeHttp";
import { ingressWindow } from "../../src/blindRendezvous/publicWindow";
import { PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS } from "../../src/utils/constants";
import { browserChatProfiles, compactChatWindows } from "./browserProfiles";
import { PrototypeStoreClient } from "../../src/blindRendezvous/prototype/storeClient";

const participantFetch =
  (
    signal: AbortSignal,
    tickets?: ReadonlyMap<string, string>,
    clock?: ReturnType<typeof pairedStoreClock>,
    measuredClock?: (offsetMs: number, rttMs: number) => void,
  ): typeof fetch =>
  async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const token = url.pathname.startsWith(PROTOTYPE_ROUTE_PREFIX + "/")
      ? tickets?.get(url.origin)
      : undefined;
    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    if (token) headers.set("authorization", "Bearer " + token);
    const sample =
      clock &&
      tickets?.has(url.origin) &&
      url.pathname === PROTOTYPE_STORE_ROUTES.descriptor;
    const sent = sample ? performance.now() : 0;
    const response = await fetch(input, {
      ...init,
      headers,
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: init?.signal ? AbortSignal.any([signal, init.signal]) : signal,
    });
    if (sample && response.ok) {
      const received = performance.now();
      const stamp = response.headers.get("x-p2party-server-time-ms");
      if (stamp && /^\d{13}$/u.test(stamp)) {
        const rtt = received - sent;
        measuredClock?.(
          Math.round(Number(stamp) - Date.now() + rtt / 2),
          Math.round(rtt),
        );
      }
      clock.observe(url.origin, stamp, sent, received);
      if (clock.problem) throw clock.problem;
    }
    return response;
  };

/** Before creating an invitation, check the two participant-supplied stores
 * using descriptor GETs only. Opening an invitation makes no store requests. */
export async function inspectBrowserStores(
  wasm: ArrayBuffer,
  origins: readonly [string, string],
  signal: AbortSignal,
) {
  signal.throwIfAborted();
  const module = await loadPrototypeCrypto(wasm);
  signal.throwIfAborted();
  const profiles = compactChatWindows.map((ms) =>
    selectPrototypeDeliveryProfile(
      browserChatProfiles.compact.name,
      BigInt(ms),
    ),
  );
  const responses = await Promise.all(
    origins.map((origin) =>
      PrototypeStoreClient.discoverProfile(
        {
          origin,
          module,
          fetch: participantFetch(signal),
          nowMs: () => BigInt(Date.now()),
        },
        profiles,
      ),
    ),
  );
  signal.throwIfAborted();
  if (responses[0].storeIdHex === responses[1].storeIdHex)
    throw Error("The two addresses identify the same store");
  if (responses[0].windowMs !== responses[1].windowMs)
    throw Error("The two stores have different schedules");
  return responses[0].windowMs;
}

export async function runBrowserTrial(
  wasm: ArrayBuffer,
  signal: AbortSignal,
  progress: (step: "discovery" | "identity" | "handoff") => void,
  {
    deliveryProfile = "experimental-compact-v1",
    deliveryWindowMs = 115n,
  }: {
    deliveryProfile?: PrototypeDeliveryProfileName;
    deliveryWindowMs?: bigint;
  } = {},
) {
  const origins = ["http://127.0.0.1:5910", "http://127.0.0.1:5911"];
  const profile = selectPrototypeDeliveryProfile(
    deliveryProfile,
    deliveryWindowMs,
  );
  const clock = { nowMs: () => BigInt(Date.now()) };
  const start = performance.now();
  const window = ingressWindow(profile.deliveryWindowMs, clock.nowMs());
  const capability = crypto.getRandomValues(new Uint8Array(32));
  const peers: PrototypeRun[] = [];
  const cores: PrototypeStoreCore[] = [];
  const handlers = new Map<
    string,
    ReturnType<typeof createPrototypeStoreHandler>
  >();
  let timer: ReturnType<typeof setInterval> | undefined;
  let ended = false;
  let requests = 0;
  let sentBytes = 0;
  let receivedBytes = 0;
  let presenceMs = 0;
  let identityMs = 0;
  const firstPhaseMs: Record<string, number> = {};
  const stop = () => {
    ended = true;
    clearInterval(timer);
    for (const peer of peers) void peer.stop();
  };
  signal.throwIfAborted();
  signal.addEventListener("abort", stop, { once: true });
  try {
    for (const origin of origins) {
      const seed = crypto.getRandomValues(new Uint8Array(32));
      const core = await PrototypeStoreCore.create({
        module: await loadPrototypeCrypto(wasm),
        seed,
        profile,
        clock,
        persistence: new MemoryStorePersistence(),
        chainStartIngressWindow: window,
        descriptorValidityMs: PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS,
        origin,
      });
      signal.throwIfAborted();
      cores.push(core);
      handlers.set(
        origin,
        createPrototypeStoreHandler({
          core,
          wholeWindowReads: profile.carrierEnvelopeCodec === 2,
        }),
      );
    }
    // The client still encodes, signs and verifies each wire message. There
    // is no default fetch here, even if a client asks for an unexpected URL.
    const localFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      signal.throwIfAborted();
      const request = new Request(input, init);
      request.signal.throwIfAborted();
      const handle = handlers.get(new URL(request.url).origin);
      if (!handle) throw Error("Unknown local rendezvous store");
      if (init?.body instanceof ArrayBuffer || ArrayBuffer.isView(init?.body)) {
        sentBytes += init.body.byteLength;
      } else if (request.body) {
        sentBytes += (await request.clone().arrayBuffer()).byteLength;
      }
      const response = await handle(request);
      const length = response.headers.get("content-length");
      receivedBytes +=
        length === null
          ? (await response.clone().arrayBuffer()).byteLength
          : Number(length);
      requests++;
      return response;
    };
    timer = setInterval(() => {
      for (const core of cores) void core.finalizeDue().catch(stop);
    }, storeFinalizationIntervalMs(profile));
    progress("discovery");
    const establish = async () => {
      const peer = await runBlindRendezvousPrototype({
        capability: capability.slice(),
        storeOrigins: origins,
        storeFetch: localFetch as typeof fetch,
        deliveryProfile,
        deliveryWindowMs,
        wasmBinary: wasm,
        rtcConfig: {
          iceServers: [],
          iceCandidatePoolSize:
            deliveryProfile === browserChatProfiles.full.name ||
            deliveryProfile === browserChatProfiles.compact.name
              ? 1
              : 0,
        },
        onEvent: ({ kind }) => {
          if (ended) return;
          if (
            ["peer-observed", "accepted", "offer-opened", "handoff"].includes(
              kind,
            ) &&
            firstPhaseMs[kind] === undefined
          )
            firstPhaseMs[kind] = Math.round(performance.now() - start);
          if (kind === "presence-published" && presenceMs === 0)
            presenceMs = Math.round(performance.now() - start);
          if (kind === "hello-opened" && identityMs === 0) {
            identityMs = Math.round(performance.now() - start);
            progress("identity");
          }
        },
      });
      if (ended) {
        await peer.stop();
        throw Error("Experiment stopped");
      }
      peers.push(peer);
      return peer;
    };
    const [sender, recipient] = await Promise.all([establish(), establish()]);
    await Promise.all(peers.map((peer) => peer.waitForPhase("handoff", 65000)));
    const left = sender.driver.handoff,
      right = recipient.driver.handoff;
    const equal = (a: Uint8Array, b: Uint8Array) =>
      a.length === b.length && a.every((byte, index) => byte === b[index]);
    if (
      !left ||
      !right ||
      left.rendezvousRole === right.rendezvousRole ||
      !equal(left.rendezvousChannelId, right.rendezvousChannelId) ||
      !equal(left.stableEdgeId, right.stableEdgeId) ||
      !equal(left.localFingerprint, right.remoteFingerprint) ||
      !equal(left.remoteFingerprint, right.localFingerprint) ||
      equal(left.peerStableEd25519PublicKey, right.peerStableEd25519PublicKey)
    )
      throw Error("The two peers did not verify the same connection");
    signal.throwIfAborted();
    progress("handoff");
    return {
      milliseconds: Math.round(performance.now() - start),
      requests,
      sentBytes,
      receivedBytes,
      presenceMs,
      identityMs,
      firstPhaseMs,
      windowMs: Number(profile.deliveryWindowMs),
      stores: handlers.size,
    };
  } finally {
    signal.removeEventListener("abort", stop);
    stop();
    await Promise.allSettled(peers.map((peer) => peer.stop()));
    capability.fill(0);
    handlers.clear();
    cores.length = 0;
  }
}

type ConnectionStage =
  | "discovery"
  | "identity"
  | "exchange"
  | "route"
  | "certificate"
  | "handshake"
  | "authenticated";

export type BrowserConnectionMeasurement =
  | IceObservation
  | { stage: "store-clock"; detail: { offsetMs: number; rttMs: number } }
  | {
      stage: "store-checkin";
      detail: {
        scannedWindows: number;
        missedWindows: number;
        bytesDownloaded: number;
      };
    };

function connectionError(message: string) {
  const error = new Error(message);
  error.name = "BlindChatConnectionError";
  return error;
}

async function browserRtcConfig(config: RTCConfiguration) {
  if (typeof RTCPeerConnection !== "function")
    throw connectionError(
      "This browser cannot open a WebRTC data channel. Open the link in another browser.",
    );
  if (config.certificates?.length || !RTCPeerConnection.generateCertificate)
    return config;
  try {
    const certificate = await RTCPeerConnection.generateCertificate({
      name: "ECDSA",
      namedCurve: "P-256",
    });
    return { ...config, certificates: [certificate] };
  } catch {
    // The engine may still expose both live fingerprints through getStats().
    return config;
  }
}

/** Connect a single visitor to a real peer through their selected stores. */
export async function connectBrowserPeer(options: {
  wasm: ArrayBuffer;
  capability: Uint8Array;
  origins: readonly [string, string];
  /** Optional prepaid admission, one opaque ticket per authenticated HTTPS store. */
  storeTickets?: readonly [string, string];
  /** Remaining booked time, measured by the admitting service. */
  discoveryTimeoutMs?: number;
  windowMs: number;
  rtcConfig: RTCConfiguration;
  signal: AbortSignal;
  onProgress: (state: ConnectionStage) => void;
  onMeasurement?: (event: BrowserConnectionMeasurement) => void;
}) {
  const { signal, onProgress } = options;
  const clock = options.storeTickets
    ? pairedStoreClock(
        Number(
          selectPrototypeDeliveryProfile(
            browserChatProfiles.compact.name,
            BigInt(options.windowMs),
          ).maxScheduleSkewMs,
        ),
      )
    : undefined;
  const discoveryMs = options.discoveryTimeoutMs ?? 16_000;
  if (
    !Number.isSafeInteger(discoveryMs) ||
    discoveryMs < 1 ||
    discoveryMs > 2_147_483_647
  )
    throw Error("Invalid discovery timeout.");
  signal.throwIfAborted();
  const controller = new AbortController();
  const lifetime = AbortSignal.any([signal, controller.signal]);
  let bytesDownloaded = 0,
    scannedWindows = 0,
    missedWindows = 0;
  let checkedIn = false;
  const measure = (event: BrowserConnectionMeasurement) => {
    try {
      options.onMeasurement?.(event);
    } catch {
      /* Diagnostics do not gate discovery. */
    }
  };
  const reportReads = () => {
    if (checkedIn && options.onMeasurement)
      measure({
        stage: "store-checkin",
        detail: { scannedWindows, missedWindows, bytesDownloaded },
      });
  };
  const introductions = new AbortController();
  let peer: PrototypeRun | undefined;
  let checkedCertificate = false;
  let deadline: ReturnType<typeof setTimeout> | undefined;
  let stage: ConnectionStage | undefined;
  const advance = (next: ConnectionStage, ms: number, message: string) => {
    if (next === stage) return;
    stage = next;
    clearTimeout(deadline);
    deadline = setTimeout(
      () => authenticated.reject(connectionError(message)),
      ms,
    );
    onProgress(next);
  };
  const stop = () => {
    controller.abort();
    return peer?.stop();
  };
  lifetime.addEventListener(
    "abort",
    () => {
      void peer?.stop();
    },
    { once: true },
  );
  const authenticated = Promise.withResolvers<void>();
  void authenticated.promise.catch(() => undefined);
  const interrupted = () => authenticated.reject(lifetime.reason);
  lifetime.addEventListener("abort", interrupted, { once: true });
  try {
    peer = await runBlindRendezvousPrototype({
      wasmBinary: options.wasm,
      capability: options.capability,
      storeOrigins: options.origins,
      requireTwoStores: true,
      ...(options.onMeasurement && {
        onDownloaded: (size: number) => {
          bytesDownloaded += size;
        },
        onReadWindows: (outcome: "scanned" | "missed", count: number) => {
          if (outcome === "scanned") scannedWindows += count;
          else missedWindows += count;
          reportReads();
        },
        onPeerConnection: (pc: RTCPeerConnection) =>
          observeIceConnection(pc, measure, lifetime),
      }),
      ...(clock && { clock, storeValidityNowMs: () => BigInt(Date.now()) }),
      deliveryProfile: browserChatProfiles.compact.name,
      deliveryWindowMs: BigInt(options.windowMs),
      rtcConfig: await browserRtcConfig(
        directIceConfiguration(options.rtcConfig),
      ),
      storeFetch: participantFetch(
        AbortSignal.any([lifetime, introductions.signal]),
        options.storeTickets
          ? new Map(
              options.origins.map((origin, i) => [
                origin,
                options.storeTickets![i],
              ]),
            )
          : undefined,
        clock,
        (offsetMs, rttMs) =>
          measure({ stage: "store-clock", detail: { offsetMs, rttMs } }),
      ),
      onEvent: ({ kind }) => {
        if (lifetime.aborted) return;
        if (kind === "presence-published" && !checkedIn) {
          checkedIn = true;
          reportReads();
        }
        if (kind === "presence-published" && options.storeTickets)
          advance(
            "discovery",
            discoveryMs,
            clock?.uncertain
              ? "The browsers could not discover each other during this introduction. Keep both tabs open, check automatic date and time on both devices and try the same invitation again."
              : "Both people checked in, but the browsers could not find each other through the stores. Keep both tabs open and reconnect.",
          );
        if (kind === "peer-observed")
          advance(
            "identity",
            15000,
            "The other browser did not complete the invitation check. Keep both tabs open and reconnect.",
          );
        if (kind === "accepted")
          advance(
            "exchange",
            32000,
            "The invitation was verified, but the browsers could not exchange connection details through the servers. Reconnect using the same invitation.",
          );
        if (kind === "handoff")
          advance(
            "route",
            32000,
            "Your browsers verified the invitation but could not open a direct connection. Keep both tabs open and try a network that permits peer-to-peer connections.",
          );
        if (kind === "webrtc-connected")
          advance(
            "certificate",
            8000,
            "The browser did not finish checking the live certificate. Reconnect or open the link in another browser.",
          );
        if (kind === "dtls-verified") {
          checkedCertificate = true;
          advance(
            "handshake",
            10000,
            "The encrypted handshake timed out. Keep both tabs open and reconnect.",
          );
        }
        if (kind === "dtls-unsupported") {
          authenticated.reject(
            connectionError(
              "This browser cannot verify the live connection certificate. Open this invitation in another browser.",
            ),
          );
          void stop();
        }
        if (
          kind === "failed" ||
          kind === "session-failed" ||
          kind === "run-stopped"
        )
          authenticated.reject(
            connectionError(
              stage === "route"
                ? "Your browsers could not open a direct connection. Keep both tabs open and try a network that permits peer-to-peer connections."
                : "The two browsers could not verify this connection. Reconnect using the same invitation.",
            ),
          );
        if (kind === "session-authenticated" && checkedCertificate)
          authenticated.resolve();
      },
    });
    lifetime.throwIfAborted();
    await authenticated.promise;
    lifetime.throwIfAborted();
    onProgress("authenticated");
    const connected = peer;
    return {
      finishIntroduction: () => {
        connected.runtime.stop();
        introductions.abort();
        reportReads();
      },
      send: (bytes: Uint8Array) => connected.sendMessage(bytes, 15000),
      receive: (timeoutMs: number) => connected.recvMessage(timeoutMs),
      stop,
    };
  } catch (error) {
    reportReads();
    await stop();
    if (clock?.problem) throw connectionError(clock.problem.message);
    throw error;
  } finally {
    clearTimeout(deadline);
    lifetime.removeEventListener("abort", interrupted);
  }
}
