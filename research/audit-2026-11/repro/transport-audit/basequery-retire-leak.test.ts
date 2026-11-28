// Scratch (audit only): does baseQuery's generation-retire path release the
// per-edge state that disconnectFromPeerQuery releases? Harness copied from
// tests/api/webrtc/baseQueryPeerSocketGeneration.test.ts.
import { beforeAll, afterAll, expect, spyOn, test } from "bun:test";
const REPO = "";

const mem: Record<string, string> = {};
(globalThis as any).localStorage ??= {
  getItem: (k: string) => (k in mem ? mem[k] : null),
  setItem: (k: string, v: string) => { mem[k] = String(v); },
  removeItem: (k: string) => { delete mem[k]; },
  clear: () => {}, key: () => null, length: 0,
};
class FakeRTCPeerConnection {
  connectionState = "new"; signalingState = "stable"; iceConnectionState = "new";
  iceGatheringState = "new"; localDescription = null; remoteDescription = null;
  constructor(public configuration: RTCConfiguration) {}
  getConfiguration() { return this.configuration; }
  setConfiguration() {}
  async setLocalDescription() {}
  async setRemoteDescription() {}
  restartIce() {}
  createDataChannel(label: string) { return { label, readyState: "connecting" }; }
  close() { this.connectionState = "closed"; this.signalingState = "closed"; }
}
(globalThis as any).RTCPeerConnection = FakeRTCPeerConnection;

const ROOM_ID = "00000000-0000-4000-8000-0000000000c1";
const ROOM_URL = "c1".repeat(32);
const SELF = "00000000-0000-4000-8000-000000000001";
const PEER = "00000000-0000-4000-8000-000000000002";
const LOWER = `${"00".repeat(31)}01`;
const HIGHER = "ff".repeat(32);
const G1 = "11111111-1111-4111-8111-111111111111";
const G2 = "22222222-2222-4222-8222-222222222222";

let webrtcBaseQuery: any, roomReducer: any, resetRatchetGate: any, orch: any, restore: () => void;
beforeAll(async () => {
  await import(`${REPO}/src/store.ts`);
  roomReducer = (await import(`${REPO}/src/reducers/roomSlice.ts`)).default;
  const dbApi = await import(`${REPO}/src/db/api.ts`);
  const spy = spyOn(dbApi, "getDBPeerIsBlacklisted").mockImplementation(async () => false);
  restore = () => spy.mockRestore();
  webrtcBaseQuery = (await import(`${REPO}/src/api/webrtc/baseQuery.ts`)).default;
  ({ resetRatchetGate } = await import(`${REPO}/src/handlers/ratchetGate.ts`));
  orch = await import(`${REPO}/src/handlers/pqHealingOrchestrator.ts`);
});
afterAll(() => restore());

test("generation retire leaves the old edge's PQ orchestrator ticking and its secrets unwiped", async () => {
  const state: any = {
    keyPair: { peerId: SELF, publicKey: HIGHER, secretKey: "", challengeId: "", challenge: "", signature: "" },
    rooms: [{ id: ROOM_ID, url: ROOM_URL, rtcConfig: { iceServers: [] }, signalingActive: true,
              handshakeStatusByPeer: {}, peers: [], channels: [], messages: [] }],
    signalingServer: { isConnected: true, isEstablishingConnection: false, isVerified: true, serverUrl: "wss://signal.example/ws" },
  };
  const api: any = {
    dispatch: (action: any) => {
      if (typeof action === "function")
        return Object.assign(Promise.resolve({ data: undefined }), { unwrap: async () => undefined });
      state.rooms = roomReducer(state.rooms, action);
      return action;
    },
    getState: () => state,
  };

  let ticksSeen = 0;
  let pqDestroyed = false;
  const ratchetState = { rootKey: new Uint8Array(32).fill(7) };
  const old: any = {
    roomId: ROOM_ID, withPeerId: PEER, withPeerPublicKey: LOWER,
    peerSocketGeneration: G1, makingOffer: false, ignoreOffer: false, iceCandidates: [],
    ratchetGateLease: resetRatchetGate(ROOM_ID, PEER), remoteTransportRebinds: 0,
    connectionState: "connected", signalingState: "stable", localDescription: null, remoteDescription: null,
    ratchetState,
    pqHealingState: {
      pendingRetryAt: null, pendingAttempts: 0, trafficBlocked: false,
      healingDue: () => { ticksSeen++; return false; },
      destroy: () => { pqDestroyed = true; },
    },
    close: () => { old.connectionState = "closed"; },
  };
  orch.installPqHealingOrchestrator(old, ROOM_ID, {
    sendControlFrame: () => true, failEdge: () => undefined, tickMs: 5,
  });

  const peers: any[] = [old];
  const result = await webrtcBaseQuery(
    { peerId: PEER, peerPublicKey: LOWER, roomId: ROOM_ID, peerConnections: peers, dataChannels: [],
      peerSocketGeneration: G2, peerSocketGenerationSource: "connection" },
    api, {},
  );
  expect(result).toEqual({ data: undefined });

  // The retire path ran: the old transport is closed and replaced.
  const retired = old.connectionState === "closed" && !peers.includes(old) && peers.length === 1;
  const before = ticksSeen;
  await new Promise((r) => setTimeout(r, 120));
  const after = ticksSeen;
  console.log(JSON.stringify({
    oldTransportRetiredAndReplaced: retired,
    orchestratorTicksIn120msAfterRetire: after - before,
    oldRatchetStateStillAttached: old.ratchetState === ratchetState,
    oldRatchetRootKeyZeroed: ratchetState.rootKey.every((b) => b === 0),
    oldPqRuntimeDestroyed: pqDestroyed,
  }));
  orch.destroyPqHealingOrchestrator(old); // stop the leaked interval so the process exits
  expect(retired).toBe(true);
});
