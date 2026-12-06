// The one-tab discovery trial: two peers and both stores in this page. The
// store server code is bundled only here; a page that talks to real stores
// loads trial.ts, which has none of it. Both clients use the normal
// prototype WebRTC and v4 session implementations. Only the store HTTP
// transport is local. Each store signs with its own key.
import { ingressWindow } from "../../src/rendezvous/publicWindow";
import { PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS } from "../../src/rendezvous/constants";
import {
  loadPrototypeCrypto,
  runBlindRendezvousPrototype,
} from "../../src/rendezvous/client";
import type { PrototypeRun } from "../../src/rendezvous/client";
import {
  selectPrototypeDeliveryProfile,
  storeFinalizationIntervalMs,
} from "../../src/rendezvous/profile";
import type { PrototypeDeliveryProfileName } from "../../src/rendezvous/profile";
import { PrototypeStoreCore } from "../../server/store/storeCore";
import { MemoryStorePersistence } from "../../server/store/storePersistence";
import { createPrototypeStoreHandler } from "../../server/store/storeHttp";
import { browserChatProfiles } from "./browserProfiles";
export { DEFAULT_BLIND_SESSION_POLICY_V1 as trialRoomPolicy } from "../../src/rendezvous/roomPolicyV4";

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
