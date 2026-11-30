export { DEFAULT_BLIND_SESSION_POLICY_V1 as trialRoomPolicy } from "../../src/blindRendezvous/roomPolicyV4";
// Both clients use the normal prototype WebRTC and v4 session implementations.
// Only the store HTTP transport is local. Each store signs with its own key.
import {
  loadPrototypeCrypto,
  runBlindRendezvousPrototype,
} from "../../src/blindRendezvous/prototype";
import type { PrototypeRun } from "../../src/blindRendezvous/prototype";
import { PROTOTYPE_DELIVERY_PROFILE_V0 as profile } from "../../src/blindRendezvous/prototype/profile";
import { PrototypeStoreCore } from "../../src/blindRendezvous/prototype/store/storeCore";
import { MemoryStorePersistence } from "../../src/blindRendezvous/prototype/store/storePersistence";
import { createPrototypeStoreHandler } from "../../src/blindRendezvous/prototype/store/storeHttp";
import { ingressWindow } from "../../src/blindRendezvous/publicWindow";
import { PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS } from "../../src/utils/constants";

export async function runBrowserTrial(
  wasm: ArrayBuffer,
  signal: AbortSignal,
  progress: (step: "discovery" | "identity" | "handoff") => void,
) {
  const origins = ["http://127.0.0.1:5910", "http://127.0.0.1:5911"];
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
      handlers.set(origin, createPrototypeStoreHandler({ core }));
    }
    // The client still encodes, signs and verifies each wire message. There
    // is no default fetch here, even if a client asks for an unexpected URL.
    const localFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      signal.throwIfAborted();
      const request = new Request(input, init);
      request.signal.throwIfAborted();
      const handle = handlers.get(new URL(request.url).origin);
      if (!handle) throw Error("Unknown local rendezvous store");
      const response = await handle(request);
      requests++;
      return response;
    };
    timer = setInterval(() => {
      for (const core of cores) void core.finalizeDue().catch(stop);
    }, 250);
    progress("discovery");
    const establish = async () => {
      const peer = await runBlindRendezvousPrototype({
        capability: capability.slice(),
        storeOrigins: origins,
        storeFetch: localFetch as typeof fetch,
        wasmBinary: wasm,
        rtcConfig: { iceServers: [] },
        onEvent: ({ kind }) => {
          if (!ended && kind === "hello-opened") progress("identity");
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
