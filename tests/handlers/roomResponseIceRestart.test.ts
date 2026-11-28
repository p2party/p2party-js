import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  spyOn,
  test,
} from "bun:test";
import { configureStore } from "@reduxjs/toolkit";

import type { IRTCPeerConnection } from "../../src/api/webrtc/interfaces";

// A room response, and the TURN expiry a signaling socket drop causes, change
// the ICE servers of every live transport in the room. Neither restarts ICE:
// an ICE restart on all N - 1 edges, from both ends at once, renegotiates every
// working edge and races (glare) for nothing. Only the edge that fails is
// repaired (iceRepair.ts). These tests drive the real handler, the real WebRTC
// API endpoint and the real listener that turns a socket drop into the expiry,
// and count restartIce() on the transports the endpoint holds.

// The handler imports the signaling API, which imports the Redux store, whose
// identity slice reads localStorage at module initialization.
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

// The store/API module cycle resolves only when entered through the store.
await import("../../src/store");

const ROOM_ID = "00000000-0000-4000-8000-0000000000a6";
const ROOM_URL = "a6".repeat(32);
const SELF_PEER_ID = "00000000-0000-4000-8000-0000000000a7";
// The higher identity is the protocol responder, so registering a transport
// opens no main channel and runs no handshake.
const SELF_PUBLIC_KEY = "ff".repeat(32);
const PEERS = [
  {
    peerId: "00000000-0000-4000-8000-0000000000b1",
    publicKey: "b1".repeat(32),
  },
  {
    peerId: "00000000-0000-4000-8000-0000000000b2",
    publicKey: "b2".repeat(32),
  },
  {
    peerId: "00000000-0000-4000-8000-0000000000b3",
    publicKey: "b3".repeat(32),
  },
];
const TURN_URL = "turn:turn.example.org:3478";

type WebrtcApi = (typeof import("../../src/api/webrtc"))["default"];
type Handler =
  (typeof import("../../src/handlers/handleWebSocketMessage"))["default"];
type Coordinator = typeof import("../../src/utils/roomRequestCoordinator");
type RoomSlice = typeof import("../../src/reducers/roomSlice");
type SignalingActions =
  (typeof import("../../src/reducers/signalingServerSlice"))["signalingServerActions"];

let webrtcApi: WebrtcApi;
let handleWebSocketMessage: Handler;
let coordinator: Coordinator;
let roomSlice: RoomSlice;
let signalingServerActions: SignalingActions;
let protocolVersion: number;
let deriveRoomLocator: (roomUrl: string) => string;
let restore: () => void;

/** A live transport, as the WebRTC API's registry holds it. */
interface FakeTransport {
  epc: IRTCPeerConnection;
  restarts: number;
  configurations: RTCConfiguration[];
}
const transports: FakeTransport[] = [];

const fakeTransport = (peer: (typeof PEERS)[number]): FakeTransport => {
  const record: FakeTransport = {
    epc: undefined as unknown as IRTCPeerConnection,
    restarts: 0,
    configurations: [],
  };
  let configuration: RTCConfiguration = { iceServers: [] };
  const epc = {
    roomId: ROOM_ID,
    withPeerId: peer.peerId,
    withPeerPublicKey: peer.publicKey,
    connectionState: "connected" as RTCPeerConnectionState,
    signalingState: "stable" as RTCSignalingState,
    // Negotiated: applyRoomIceConfiguration restarts only such a transport,
    // so a restart flag set to true would reach every one of these.
    localDescription: { type: "offer", sdp: "v=0\r\n" },
    remoteDescription: { type: "answer", sdp: "v=0\r\n" },
    getConfiguration: () => configuration,
    setConfiguration: (next: RTCConfiguration) => {
      configuration = next;
      record.configurations.push(next);
    },
    restartIce: () => {
      record.restarts += 1;
    },
    close: () => {
      (epc as { connectionState: RTCPeerConnectionState }).connectionState =
        "closed";
    },
  };
  record.epc = epc as unknown as IRTCPeerConnection;
  return record;
};

const turnUrlsOf = (configuration: RTCConfiguration | undefined): string[] =>
  (configuration?.iceServers ?? []).flatMap((server) =>
    Array.isArray(server.urls) ? server.urls : [server.urls],
  );

/** Event-loop turns until `condition` holds, or `maxTurns` have passed. */
const untilTurns = async (
  condition: () => boolean,
  maxTurns = 200,
): Promise<void> => {
  for (let turn = 0; turn < maxTurns && !condition(); turn++)
    await new Promise((resolve) => setImmediate(resolve));
};

beforeAll(async () => {
  const dbApi = await import("../../src/db/api");
  // Under `bun test` the database worker is absent and the fail-closed
  // blacklist lookup would refuse every peer.
  const blacklist = spyOn(dbApi, "getDBPeerIsBlacklisted").mockImplementation(
    async () => false,
  );
  // Building a real RTCPeerConnection is not what these tests are about.
  const connectModule = await import("../../src/handlers/handleConnectToPeer");
  const connect = spyOn(
    connectModule,
    "handleConnectToPeer",
  ).mockImplementation(
    (async ({ peerId }: { peerId: string }) =>
      transports.find((transport) => transport.epc.withPeerId === peerId)
        ?.epc) as never,
  );
  restore = () => {
    blacklist.mockRestore();
    connect.mockRestore();
  };

  ({ default: webrtcApi } = await import("../../src/api/webrtc"));
  ({ default: handleWebSocketMessage } =
    await import("../../src/handlers/handleWebSocketMessage"));
  coordinator = await import("../../src/utils/roomRequestCoordinator");
  roomSlice = await import("../../src/reducers/roomSlice");
  ({ signalingServerActions } =
    await import("../../src/reducers/signalingServerSlice"));
  ({ SIGNALING_PROTOCOL_VERSION: protocolVersion } =
    await import("../../src/utils/constants"));
  ({ deriveRoomLocator } = await import("../../src/utils/roomLocator"));
});

afterEach(() => {
  coordinator.resetRoomRequestLifecycle("room response ICE test cleanup");
});

afterAll(() => {
  restore();
});

/**
 * The application's reducers and the two middlewares these paths go through:
 * the WebRTC API (whose registry the transports are in) and the identity
 * listener (which turns a socket drop into the TURN expiry).
 */
const makeStore = async () => {
  const { default: roomReducer } = await import("../../src/reducers/roomSlice");
  const { default: signalingServerReducer } =
    await import("../../src/reducers/signalingServerSlice");
  const { default: keyPairListenerMiddleware } =
    await import("../../src/middleware/keyPairListenerMiddleware");
  return configureStore({
    reducer: {
      rooms: roomReducer,
      signalingServer: signalingServerReducer,
      keyPair: () => ({
        peerId: SELF_PEER_ID,
        publicKey: SELF_PUBLIC_KEY,
        secretKey: "",
        challengeId: "",
        challenge: "",
        signature: "",
      }),
      [webrtcApi.reducerPath]: webrtcApi.reducer,
    },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware({
        serializableCheck: false,
        immutableCheck: false,
      }).concat(webrtcApi.middleware, keyPairListenerMiddleware.middleware),
    // RTK's default batching notifies on a timer; a tick leaves none behind.
    enhancers: (defaults) => defaults({ autoBatch: { type: "tick" } }),
  });
};
type TestStore = Awaited<ReturnType<typeof makeStore>>;

/** A room with one connected, negotiated transport per peer. */
const roomWithConnectedEdges = async (): Promise<TestStore> => {
  const store = await makeStore();
  store.dispatch(roomSlice.setRoom({ url: ROOM_URL, id: ROOM_ID }));
  transports.splice(0, transports.length, ...PEERS.map(fakeTransport));
  for (const peer of PEERS)
    await store.dispatch(
      webrtcApi.endpoints.connectWithPeer.initiate(
        {
          roomId: ROOM_ID,
          peerId: peer.peerId,
          peerPublicKey: peer.publicKey,
          rtcConfig: { iceServers: [] },
        },
        { track: false },
      ) as never,
    );
  return store;
};

const removeEdges = async (store: TestStore): Promise<void> => {
  for (const peer of PEERS)
    await store.dispatch(
      webrtcApi.endpoints.disconnectFromPeer.initiate(
        { roomId: ROOM_ID, peerId: peer.peerId },
        { track: false },
      ) as never,
    );
};

/** A correlated room response carrying a TURN bundle, applied by the handler. */
const applyRoomResponse = async (store: TestStore): Promise<void> => {
  let roomRequestId = "";
  const pending = coordinator.requestRoomResponse(
    SELF_PEER_ID,
    ROOM_URL,
    (request) => {
      roomRequestId = request.roomRequestId;
    },
  );
  const expiresAtUnixSeconds = Math.floor(Date.now() / 1_000) + 3_600;
  const message = {
    type: "roomId",
    roomId: ROOM_ID,
    roomLocator: deriveRoomLocator(ROOM_URL),
    roomRequestId,
    protocolVersion,
    turnCredentials: {
      urls: [TURN_URL],
      username: `${String(expiresAtUnixSeconds)}:${"Aa_-".repeat(5)}Z0`,
      credential: "XY6V5LzRrbIFUOH5w0qdZ90iYuQ=",
      expiresAtUnixSeconds,
    },
  };
  const ws = {
    url: "wss://signal.example.org/ws",
    send: () => undefined,
    close: () => undefined,
  } as unknown as WebSocket;
  await handleWebSocketMessage(
    { data: JSON.stringify(message) } as MessageEvent,
    ws,
    store as never,
  );
  // The response was accepted and committed, not refused on the way.
  await pending;
};

describe("room configuration changes do not restart ICE", () => {
  test("a room response applied to a room with connected edges restarts ICE on none of them", async () => {
    const store = await roomWithConnectedEdges();
    try {
      await applyRoomResponse(store);

      // Not vacuous: every edge received the room's new relay configuration.
      expect(store.getState().rooms[0].signalingTurnCredentials?.urls).toEqual([
        TURN_URL,
      ]);
      for (const transport of transports) {
        expect(transport.configurations).toHaveLength(1);
        expect(turnUrlsOf(transport.configurations[0])).toContain(TURN_URL);
        expect(transport.restarts).toBe(0);
      }
    } finally {
      await removeEdges(store);
    }
  });

  test("a signaling socket drop expires the TURN configuration without restarting ICE", async () => {
    const store = await roomWithConnectedEdges();
    try {
      await applyRoomResponse(store);
      expect(coordinator.roomRequestCoordinatorCounts().refreshTimers).toBe(1);

      store.dispatch(signalingServerActions.disconnect());
      await untilTurns(() =>
        transports.every((transport) => transport.configurations.length === 2),
      );

      // The drop removed the managed relay from every edge...
      expect(store.getState().rooms[0].signalingTurnCredentials).toBeNull();
      expect(coordinator.roomRequestCoordinatorCounts().refreshTimers).toBe(0);
      for (const transport of transports) {
        expect(transport.configurations).toHaveLength(2);
        expect(turnUrlsOf(transport.configurations[1])).not.toContain(TURN_URL);
        // ...and kept every one of them on its working ICE session.
        expect(transport.restarts).toBe(0);
        expect(transport.epc.connectionState).toBe("connected");
      }
    } finally {
      await removeEdges(store);
    }
  });
});
