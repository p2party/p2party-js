import { ownTestTransports } from "../../support/transportFixture";
import { afterEach, beforeAll, describe, expect, test } from "bun:test";

import type { BaseQueryApi } from "@reduxjs/toolkit/query";
import type {
  IRTCDataChannel,
  IRTCIceCandidate,
  IRTCPeerConnection,
} from "../../../src/api/webrtc/interfaces";

// A signaling server relays `description` frames and names their sender's key
// in `fromPeerPublicKey`. Once an edge has authenticated a key, a frame naming
// another one must not reach it: before this, one forged offer with a fresh
// DTLS fingerprint ended the authenticated edge (ratchet wiped) and rebuilt the
// peer id's transport pinned to the frame's key.

// setDescriptionQuery reaches the Redux store, whose identity slice reads
// localStorage at module initialisation.
const localStorageMemory: Record<string, string> = {};
(globalThis as unknown as { localStorage?: Storage }).localStorage ??= {
  getItem: (key: string) =>
    key in localStorageMemory ? localStorageMemory[key] : null,
  setItem: (key: string, value: string) => {
    localStorageMemory[key] = String(value);
  },
  removeItem: (key: string) => {
    delete localStorageMemory[key];
  },
  clear: () => {
    for (const key of Object.keys(localStorageMemory))
      delete localStorageMemory[key];
  },
  key: () => null,
  length: 0,
} as Storage;

// Distinct from every other suite: the ratchet gate is process-global.
const ROOM_ID = "00000000-0000-4000-8000-0000000000c1";
const ROOM_URL = "c1".repeat(32);
const SELF_PEER_ID = "00000000-0000-4000-8000-0000000000c2";
const PEER_ID = "00000000-0000-4000-8000-0000000000c3";
// The lower canonical identity is the initiator that opens `main`.
const SELF_KEY = `${"00".repeat(31)}01`;
const BOB_KEY = "ff".repeat(32); // the key the edge authenticated
const MALLORY_KEY = "ee".repeat(32); // a key a forged frame names
const OTHER_KEY = "dd".repeat(32);

const sdp = (byte: string): string =>
  "v=0\r\n" +
  `a=fingerprint:sha-256 ${Array<string>(32).fill(byte).join(":")}\r\n` +
  "a=setup:actpass\r\n";

const fakeChannel = (label: string, readyState: RTCDataChannelState) => {
  let state = readyState;
  return {
    label,
    get readyState() {
      return state;
    },
    binaryType: "blob",
    send: () => undefined,
    close: () => {
      state = "closed";
    },
  } as unknown as IRTCDataChannel;
};

const own = ownTestTransports();

class FakeRTCPeerConnection {
  static created: FakeRTCPeerConnection[] = [];
  connectionState: RTCPeerConnectionState = "new";
  signalingState: RTCSignalingState = "stable";
  iceConnectionState: RTCIceConnectionState = "new";
  iceGatheringState: RTCIceGatheringState = "new";
  localDescription: RTCSessionDescription | null = null;
  remoteDescription: RTCSessionDescription | null = null;
  constructor(readonly configuration: RTCConfiguration) {
    own(this);
    FakeRTCPeerConnection.created.push(this);
  }
  getConfiguration() {
    return this.configuration;
  }
  setConfiguration() {}
  async setLocalDescription(init?: RTCSessionDescriptionInit) {
    if (init?.type === "rollback") {
      this.signalingState = "stable";
      return;
    }
    this.localDescription = {
      type: this.signalingState === "have-remote-offer" ? "answer" : "offer",
      sdp: sdp("11"),
    } as RTCSessionDescription;
    this.signalingState =
      this.signalingState === "have-remote-offer"
        ? "stable"
        : "have-local-offer";
  }
  async setRemoteDescription(init: RTCSessionDescriptionInit) {
    this.remoteDescription = init as RTCSessionDescription;
    this.signalingState =
      init.type === "offer" ? "have-remote-offer" : "stable";
  }
  createDataChannel(label: string) {
    return fakeChannel(label, "connecting") as unknown as RTCDataChannel;
  }
  restartIce() {}
  close() {
    this.connectionState = "closed";
    this.signalingState = "closed";
  }
}
(globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection =
  FakeRTCPeerConnection;

let setDescription: typeof import("../../../src/api/webrtc/setDescriptionQuery").default;
let disconnectPeer: typeof import("../../../src/api/webrtc/disconnectFromPeerQuery").default;
let resetRatchetGate: typeof import("../../../src/handlers/ratchetGate").resetRatchetGate;
let openRatchetGate: typeof import("../../../src/handlers/ratchetGate").openRatchetGate;
let roomSlice: typeof import("../../../src/reducers/roomSlice");
let DEFAULT_ROOM_POLICY_V1: typeof import("../../../src/roomPolicy").DEFAULT_ROOM_POLICY_V1;
let MAX_PEER_KEY_CONFLICTS_PER_ROOM: typeof import("../../../src/utils/constants").MAX_PEER_KEY_CONFLICTS_PER_ROOM;
let connectWithPeer: typeof import("../../../src/api/webrtc/baseQuery").default;
let handleConnectToPeer: typeof import("../../../src/handlers/handleConnectToPeer").handleConnectToPeer;

beforeAll(async () => {
  await import("../../../src/store");
  ({ default: setDescription } =
    await import("../../../src/api/webrtc/setDescriptionQuery"));
  ({ default: disconnectPeer } =
    await import("../../../src/api/webrtc/disconnectFromPeerQuery"));
  ({ resetRatchetGate, openRatchetGate } =
    await import("../../../src/handlers/ratchetGate"));
  roomSlice = await import("../../../src/reducers/roomSlice");
  ({ DEFAULT_ROOM_POLICY_V1 } = await import("../../../src/roomPolicy"));
  ({ MAX_PEER_KEY_CONFLICTS_PER_ROOM } =
    await import("../../../src/utils/constants"));
  ({ default: connectWithPeer } =
    await import("../../../src/api/webrtc/baseQuery"));
  ({ handleConnectToPeer } =
    await import("../../../src/handlers/handleConnectToPeer"));
});

afterEach(() => {
  resetRatchetGate(ROOM_ID, PEER_ID);
  FakeRTCPeerConnection.created.length = 0;
});

interface Edge {
  epc: IRTCPeerConnection;
  rootKey: Uint8Array;
}

/**
 * An existing edge to PEER_ID built for BOB_KEY. `authenticated` gives it an
 * open main, a live ratchet and an open gate; otherwise main is open (a
 * handshake in flight) but nothing is proven yet.
 */
const existingEdge = (authenticated: boolean): Edge => {
  const rootKey = new Uint8Array(32).fill(7);
  const lease = resetRatchetGate(ROOM_ID, PEER_ID);
  if (authenticated)
    expect(openRatchetGate(ROOM_ID, PEER_ID, lease)).toBe(true);
  const epc = {
    roomId: ROOM_ID,
    withPeerId: PEER_ID,
    withPeerPublicKey: BOB_KEY,
    makingOffer: false,
    ignoreOffer: false,
    iceCandidates: [],
    ratchetGateLease: lease,
    remoteTransportRebinds: 0,
    signalingState: "stable",
    connectionState: "connected",
    remoteDescription: { type: "answer", sdp: sdp("aa") },
    localDescription: { type: "offer", sdp: sdp("11") },
    ondatachannel: () => undefined,
    mainChannel: fakeChannel("main", "open"),
    ratchetState: authenticated
      ? {
          rootSuite: "hybrid-3dh-mlkem768-cpace21-v4",
          rootKey,
          sendingChainKey: null,
          receivingChainKey: null,
          dhSelfPub: new Uint8Array(32),
          dhSelfSec: new Uint8Array(32),
          dhRemotePub: null,
          Ns: 0,
          Nr: 0,
          PN: 0,
          skipped: new Map<string, Uint8Array>(),
        }
      : undefined,
    setRemoteDescription: async () => undefined,
    setLocalDescription: async () => undefined,
    createDataChannel: (label: string) => fakeChannel(label, "connecting"),
    close: () => {
      (epc as { connectionState: string }).connectionState = "closed";
      (epc as { signalingState: string }).signalingState = "closed";
    },
  } as unknown as IRTCPeerConnection;
  own(epc);
  return { epc, rootKey };
};

const harness = (epc: IRTCPeerConnection) => {
  const dispatched: unknown[] = [];
  const state = {
    keyPair: {
      peerId: SELF_PEER_ID,
      publicKey: SELF_KEY,
      secretKey: "",
      challengeId: "",
      challenge: "",
      signature: "",
    },
    rooms: [
      {
        id: ROOM_ID,
        url: ROOM_URL,
        rtcConfig: { iceServers: [] },
        signalingActive: true,
        policy: DEFAULT_ROOM_POLICY_V1,
        peers: [{ peerId: PEER_ID, peerPublicKey: BOB_KEY }],
        channels: [],
        messages: [],
      },
    ],
    signalingServer: {
      isConnected: true,
      isEstablishingConnection: false,
      isVerified: true,
      serverUrl: "wss://signal.example/ws",
    },
  };
  const api = {
    dispatch: (action: unknown) => {
      dispatched.push(action);
      return { unwrap: async () => undefined };
    },
    getState: () => state,
  } as unknown as BaseQueryApi;
  const peerConnections: IRTCPeerConnection[] = [epc];
  const dataChannels: IRTCDataChannel[] = [];
  const iceCandidates: IRTCIceCandidate[] = [];
  const disconnects: unknown[] = [];
  const offer = async (peerPublicKey: string, fingerprint: string) => {
    await setDescription(
      {
        peerId: PEER_ID,
        peerPublicKey,
        roomId: ROOM_ID,
        description: {
          type: "offer",
          sdp: sdp(fingerprint),
        } as RTCSessionDescription,
        rtcConfig: { iceServers: [] },
        peerConnections,
        iceCandidates,
        dataChannels,
        disconnectPeer: async (params) => {
          disconnects.push(params);
          await disconnectPeer(
            { ...params, peerConnections, dataChannels, iceCandidates },
            api,
            {},
          );
        },
      },
      api,
      {},
    );
  };
  return { api, dispatched, peerConnections, disconnects, offer };
};

const ofType = (dispatched: unknown[], type: string): unknown[] =>
  dispatched.filter((action) => (action as { type?: string }).type === type);

const quietly = async (body: () => Promise<void>): Promise<void> => {
  const warn = console.warn;
  console.warn = () => undefined;
  try {
    await body();
  } finally {
    console.warn = warn;
  }
};

describe("a description naming another key for an authenticated peer", () => {
  test("the audit's forged offer leaves the edge open with its ratchet intact", async () => {
    const { epc, rootKey } = existingEdge(true);
    const { dispatched, peerConnections, disconnects, offer } = harness(epc);

    await quietly(() => offer(MALLORY_KEY, "bb"));

    expect(disconnects).toEqual([]);
    expect(peerConnections).toEqual([epc]);
    expect(epc.connectionState).toBe("connected");
    expect(epc.withPeerPublicKey).toBe(BOB_KEY);
    expect(epc.ratchetState?.rootKey).toBe(rootKey);
    expect(rootKey.every((byte) => byte === 7)).toBe(true);
    expect(epc.remoteDescription?.sdp).toBe(sdp("aa"));
    expect(FakeRTCPeerConnection.created).toEqual([]);
    expect(ofType(dispatched, roomSlice.setPeer.type)).toEqual([]);
    expect(ofType(dispatched, roomSlice.deletePeer.type)).toEqual([]);
    expect(ofType(dispatched, roomSlice.notePeerKeyConflict.type)).toEqual([
      roomSlice.notePeerKeyConflict({
        roomId: ROOM_ID,
        peerId: PEER_ID,
        offeredPublicKey: MALLORY_KEY,
        authenticatedPeerId: PEER_ID,
        authenticatedPublicKey: BOB_KEY,
      }),
    ]);
  });

  test("the application is told once per peer id and offered key", async () => {
    const { epc } = existingEdge(true);
    const { dispatched, offer } = harness(epc);

    await quietly(async () => {
      await offer(MALLORY_KEY, "bb");
      await offer(MALLORY_KEY, "cc");
      await offer(OTHER_KEY, "bb");
    });

    // Feed what the query dispatched through the real reducer.
    let rooms = roomSlice.default(
      undefined,
      roomSlice.setRoom({ url: ROOM_URL, id: ROOM_ID }),
    );
    for (const action of ofType(dispatched, roomSlice.notePeerKeyConflict.type))
      rooms = roomSlice.default(
        rooms,
        action as ReturnType<typeof roomSlice.notePeerKeyConflict>,
      );
    expect(rooms[0].peerKeyConflicts).toEqual([
      {
        peerId: PEER_ID,
        offeredPublicKey: MALLORY_KEY,
        authenticatedPeerId: PEER_ID,
        authenticatedPublicKey: BOB_KEY,
      },
      {
        peerId: PEER_ID,
        offeredPublicKey: OTHER_KEY,
        authenticatedPeerId: PEER_ID,
        authenticatedPublicKey: BOB_KEY,
      },
    ]);
  });

  test("a room keeps at most MAX_PEER_KEY_CONFLICTS_PER_ROOM records, oldest out first", () => {
    let rooms = roomSlice.default(
      undefined,
      roomSlice.setRoom({ url: ROOM_URL, id: ROOM_ID }),
    );
    const offered = (i: number) => i.toString(16).padStart(64, "0");
    for (let i = 0; i <= MAX_PEER_KEY_CONFLICTS_PER_ROOM; i++)
      rooms = roomSlice.default(
        rooms,
        roomSlice.notePeerKeyConflict({
          roomId: ROOM_ID,
          peerId: PEER_ID,
          offeredPublicKey: offered(i),
          authenticatedPeerId: PEER_ID,
          authenticatedPublicKey: BOB_KEY,
        }),
      );
    const kept = rooms[0].peerKeyConflicts!;
    expect(kept).toHaveLength(MAX_PEER_KEY_CONFLICTS_PER_ROOM);
    expect(kept[0].offeredPublicKey).toBe(offered(1));
    expect(kept.at(-1)!.offeredPublicKey).toBe(
      offered(MAX_PEER_KEY_CONFLICTS_PER_ROOM),
    );
  });

  test("a same-key re-offer still replaces the transport, pinned to the authenticated key", async () => {
    const { epc, rootKey } = existingEdge(true);
    const { dispatched, peerConnections, disconnects, offer } = harness(epc);

    await offer(BOB_KEY, "bb");

    expect(disconnects).toEqual([{ roomId: ROOM_ID, peerId: PEER_ID }]);
    expect(epc.connectionState).toBe("closed");
    expect(rootKey.every((byte) => byte === 0)).toBe(true);
    expect(peerConnections).toHaveLength(1);
    expect(peerConnections[0]).not.toBe(epc);
    expect(peerConnections[0].withPeerPublicKey).toBe(BOB_KEY);
    expect(ofType(dispatched, roomSlice.setPeer.type)).toEqual([
      roomSlice.setPeer({
        roomId: ROOM_ID,
        peerId: PEER_ID,
        peerPublicKey: BOB_KEY,
      }),
    ]);
    expect(ofType(dispatched, roomSlice.notePeerKeyConflict.type)).toEqual([]);
  });

  test("a replacement is built for the replaced edge's key, never for the frame's", async () => {
    // Main is open but nothing is proven yet, so the offer is not refused;
    // the transport is still replaced (an open main counts for that), and the
    // replacement keeps the key the edge was dialled for.
    const { epc } = existingEdge(false);
    const { dispatched, peerConnections, offer } = harness(epc);

    await offer(MALLORY_KEY, "bb");

    expect(epc.connectionState).toBe("closed");
    expect(peerConnections).toHaveLength(1);
    expect(peerConnections[0].withPeerPublicKey).toBe(BOB_KEY);
    expect(ofType(dispatched, roomSlice.setPeer.type)).toEqual([
      roomSlice.setPeer({
        roomId: ROOM_ID,
        peerId: PEER_ID,
        peerPublicKey: BOB_KEY,
      }),
    ]);
    expect(ofType(dispatched, roomSlice.notePeerKeyConflict.type)).toEqual([]);
  });
});

describe("the transport queries apply the same rule under the room/peer lock", () => {
  // The frame passed where frames enter (its edge had not authenticated
  // yet); the handshake finished before the query took the room/peer lock.
  test("a connection naming another key with a new socket generation retires nothing", async () => {
    const { epc, rootKey } = existingEdge(true);
    epc.peerSocketGeneration = "44444444-4444-4444-8444-444444444444";
    const { api, dispatched, peerConnections } = harness(epc);

    let result: unknown;
    await quietly(async () => {
      result = await connectWithPeer(
        {
          peerId: PEER_ID,
          peerPublicKey: MALLORY_KEY,
          roomId: ROOM_ID,
          rtcConfig: { iceServers: [] },
          peerSocketGeneration: "55555555-5555-4555-8555-555555555555",
          peerSocketGenerationSource: "connection",
          peerConnections,
          dataChannels: [],
        },
        api,
        {},
      );
    });

    expect(result).toEqual({
      error: "Peer is authenticated under another key",
    });
    expect(peerConnections).toEqual([epc]);
    expect(epc.connectionState).toBe("connected");
    expect(rootKey.every((byte) => byte === 7)).toBe(true);
    expect(FakeRTCPeerConnection.created).toEqual([]);
    expect(ofType(dispatched, roomSlice.notePeerKeyConflict.type)).toHaveLength(
      1,
    );
  });

  test("handleConnectToPeer builds no second connection for another key", async () => {
    const { epc, rootKey } = existingEdge(true);
    const { api, dispatched, peerConnections } = harness(epc);

    await quietly(async () => {
      await expect(
        handleConnectToPeer(
          {
            peerId: PEER_ID,
            peerPublicKey: MALLORY_KEY,
            roomId: ROOM_ID,
            peerConnections,
            rtcConfig: { iceServers: [] },
          },
          api,
        ),
      ).rejects.toThrow("Peer is authenticated under another key");
    });

    expect(peerConnections).toEqual([epc]);
    expect(epc.connectionState).toBe("connected");
    expect(rootKey.every((byte) => byte === 7)).toBe(true);
    expect(FakeRTCPeerConnection.created).toEqual([]);
    expect(dispatched.filter((action) => typeof action === "function")).toEqual(
      [],
    );
  });

  test("handleConnectToPeer retires no authenticated edge as an alias of its key", async () => {
    const { epc, rootKey } = existingEdge(true);
    const { api, dispatched, peerConnections } = harness(epc);

    await quietly(async () => {
      await expect(
        handleConnectToPeer(
          {
            peerId: "00000000-0000-4000-8000-0000000000c4",
            peerPublicKey: BOB_KEY,
            roomId: ROOM_ID,
            peerConnections,
            rtcConfig: { iceServers: [] },
          },
          api,
        ),
      ).rejects.toThrow("Peer is authenticated under another key");
    });

    expect(peerConnections).toEqual([epc]);
    expect(epc.connectionState).toBe("connected");
    expect(rootKey.every((byte) => byte === 7)).toBe(true);
    expect(dispatched.filter((action) => typeof action === "function")).toEqual(
      [],
    );
  });
});
