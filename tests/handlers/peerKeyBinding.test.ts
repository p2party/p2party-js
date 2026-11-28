import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  spyOn,
  test,
} from "bun:test";

import type { BaseQueryApi } from "@reduxjs/toolkit/query";
import type { IRTCPeerConnection } from "../../src/api/webrtc/interfaces";
import type { ManagedRoom } from "../../src/reducers/roomSlice";

// SEC-SDK-3, every server frame that names a peer's key. While the edge to a
// peer id has authenticated, a frame that names another key for that peer id,
// or that edge's key under another peer id, is dropped where every server
// frame passes (handleWebSocketMessage, through peerKeyBinding): nothing is
// recorded, dialled, re-described or torn down, and the room's
// peerKeyConflicts says so once per (peer id, offered key). A frame naming the
// authenticated pair is handled as before.

// The handler imports the signaling API, which imports the Redux store, whose
// identity slice reads localStorage at module initialisation.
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

const ROOM_ID = "00000000-0000-4000-8000-0000000000a1";
const SELF_PEER_ID = "00000000-0000-4000-8000-0000000000a2";
const PEER_ID = "00000000-0000-4000-8000-0000000000a3";
const ALIAS_PEER_ID = "00000000-0000-4000-8000-0000000000a4";
const SELF_KEY = `${"00".repeat(31)}01`;
const BOB_KEY = "b0".repeat(32); // the key the edge authenticated
const MALLORY_KEY = "e0".repeat(32); // a key a frame names instead
const GENERATION = "33333333-3333-4333-8333-333333333333";

type Handler = typeof import("../../src/handlers/handleWebSocketMessage");
type RoomSlice = typeof import("../../src/reducers/roomSlice");
type Debouncer = typeof import("../../src/utils/signalingPeerRequestDebouncer");

let handleWebSocketMessage: Handler["default"];
let roomSlice: RoomSlice;
let debouncer: Debouncer["signalingPeerRequestDebouncer"];
let edges: IRTCPeerConnection[] = [];
/** Every RTK endpoint the handler initiated, by name. */
let initiated: string[] = [];
let onBlacklistLookup: () => void = () => undefined;
let restore: () => void;

beforeAll(async () => {
  await import("../../src/store");
  const dbApi = await import("../../src/db/api");
  const webrtc = await import("../../src/api/webrtc");
  const { default: signalingServerApi } =
    await import("../../src/api/signalingServerApi");
  const spies = [
    spyOn(dbApi, "getDBPeerIsBlacklisted").mockImplementation(async () => {
      onBlacklistLookup();
      return false;
    }),
    spyOn(dbApi, "getDBAddressBookEntry").mockImplementation(
      async () => undefined,
    ),
    spyOn(webrtc, "snapshotPeerConnections").mockImplementation(
      () => edges as never,
    ),
    ...(
      [
        ["connectWithPeer", webrtc.default.endpoints.connectWithPeer],
        ["setDescription", webrtc.default.endpoints.setDescription],
        ["setCandidate", webrtc.default.endpoints.setCandidate],
        ["disconnectFromPeer", webrtc.default.endpoints.disconnectFromPeer],
        ["sendMessage", signalingServerApi.endpoints.sendMessage],
      ] as const
    ).map(([name, endpoint]) =>
      spyOn(endpoint, "initiate").mockImplementation((() => {
        initiated.push(name);
        return () => ({ unwrap: async () => undefined });
      }) as never),
    ),
  ];
  restore = () => {
    for (const spy of spies) spy.mockRestore();
  };
  ({ default: handleWebSocketMessage } =
    await import("../../src/handlers/handleWebSocketMessage"));
  roomSlice = await import("../../src/reducers/roomSlice");
  ({ signalingPeerRequestDebouncer: debouncer } =
    await import("../../src/utils/signalingPeerRequestDebouncer"));
});

afterAll(() => restore());

afterEach(() => {
  debouncer.cancelRoom(ROOM_ID);
  edges = [];
  initiated = [];
  onBlacklistLookup = () => undefined;
});

interface Harness {
  rooms: () => ManagedRoom[];
  deliver: (frame: unknown) => Promise<void>;
}

/** A room holding PEER_ID under BOB_KEY, behind a reducer-backed api. */
const harness = (): Harness => {
  let rooms = roomSlice.default(
    undefined,
    roomSlice.setRoom({ url: "a1".repeat(32), id: ROOM_ID }),
  );
  rooms = roomSlice.default(
    rooms,
    roomSlice.setPeer({
      roomId: ROOM_ID,
      peerId: PEER_ID,
      peerPublicKey: BOB_KEY,
    }),
  );
  const api = {
    getState: () => ({
      keyPair: {
        peerId: SELF_PEER_ID,
        publicKey: SELF_KEY,
        secretKey: "",
        challengeId: "",
        challenge: "cc".repeat(32),
        signature: "dd".repeat(64),
      },
      rooms,
      signalingServer: {
        isConnected: true,
        isEstablishingConnection: false,
        isVerified: true,
        serverUrl: "wss://signal.example/ws",
      },
    }),
    dispatch: (action: unknown) => {
      if (typeof action === "function") return (action as () => unknown)();
      rooms = roomSlice.default(rooms, action as never);
      return action;
    },
  } as unknown as BaseQueryApi;
  return {
    rooms: () => rooms,
    deliver: async (frame) => {
      await handleWebSocketMessage(
        { data: JSON.stringify(frame) } as MessageEvent,
        { readyState: 1, send: () => undefined } as unknown as WebSocket,
        api,
        () => true,
      );
    },
  };
};

interface SealedEdge {
  epc: IRTCPeerConnection;
  rootKey: Uint8Array;
}

/** An edge to PEER_ID that has authenticated BOB_KEY: a live ratchet. */
const authenticatedEdge = (authenticated = true): SealedEdge => {
  const rootKey = new Uint8Array(32).fill(9);
  const epc = {
    roomId: ROOM_ID,
    withPeerId: PEER_ID,
    withPeerPublicKey: BOB_KEY,
    connectionState: "connected",
    ratchetState: authenticated ? { rootKey } : undefined,
  } as unknown as IRTCPeerConnection;
  edges = [epc];
  return { epc, rootKey };
};

const expectSealed = (edge: SealedEdge, h: Harness): void => {
  expect(edges).toEqual([edge.epc]);
  expect(edge.epc.withPeerPublicKey).toBe(BOB_KEY);
  expect(edge.epc.ratchetState?.rootKey).toBe(edge.rootKey);
  expect(edge.rootKey.every((byte) => byte === 9)).toBe(true);
  expect(initiated).toEqual([]);
  const room = h.rooms()[0];
  expect(room.peers).toEqual([{ peerId: PEER_ID, peerPublicKey: BOB_KEY }]);
  expect(room.knownPeers).toBeUndefined();
};

const conflict = (peerId: string, offeredPublicKey: string) => ({
  peerId,
  offeredPublicKey,
  authenticatedPeerId: PEER_ID,
  authenticatedPublicKey: BOB_KEY,
});

const description = (fromPeerPublicKey: string) => ({
  type: "description",
  description: { type: "offer", sdp: "v=0\r\n" },
  fromPeerId: PEER_ID,
  fromPeerPublicKey,
  roomId: ROOM_ID,
  protocolVersion: 5,
});

const connection = (fromPeerId: string, fromPeerPublicKey: string) => ({
  type: "connection",
  fromPeerId,
  fromPeerPublicKey,
  fromPeerSocketGeneration: GENERATION,
  roomId: ROOM_ID,
  labels: ["main"],
  protocolVersion: 5,
});

const delta = (publicKey: string) => ({
  type: "peers",
  roomId: ROOM_ID,
  rosterKind: "delta",
  peers: [{ id: PEER_ID, publicKey, socketGeneration: GENERATION }],
  protocolVersion: 5,
});

const snapshot = (publicKey: string) => ({
  type: "peers",
  roomId: ROOM_ID,
  rosterKind: "snapshot",
  rosterRequestId: debouncer.beginRosterRequest(ROOM_ID),
  peers: [{ id: PEER_ID, publicKey, socketGeneration: GENERATION }],
  protocolVersion: 5,
});

const introduction = (publicKey: string) => ({
  type: "peerConnection",
  roomId: ROOM_ID,
  peer: { id: PEER_ID, publicKey, socketGeneration: GENERATION },
  protocolVersion: 5,
});

const quietly = async <T>(body: () => Promise<T>): Promise<T> => {
  const warn = console.warn;
  console.warn = () => undefined;
  try {
    return await body();
  } finally {
    console.warn = warn;
  }
};

describe("a server frame naming another key for an authenticated peer is dropped", () => {
  const cases: Array<[string, () => unknown]> = [
    ["description", () => description(MALLORY_KEY)],
    ["connection", () => connection(PEER_ID, MALLORY_KEY)],
    ["peers delta", () => delta(MALLORY_KEY)],
    ["peers snapshot", () => snapshot(MALLORY_KEY)],
    ["peerConnection introduction", () => introduction(MALLORY_KEY)],
  ];
  for (const [name, frame] of cases)
    test(`${name}: the edge, its ratchet and the roster key are untouched`, async () => {
      const edge = authenticatedEdge();
      const h = harness();

      await quietly(async () => {
        await h.deliver(frame());
        await h.deliver(frame());
      });

      expectSealed(edge, h);
      expect(h.rooms()[0].peerKeyConflicts).toEqual([
        conflict(PEER_ID, MALLORY_KEY),
      ]);
    });

  test("the authenticated key under another peer id is dropped too", async () => {
    const edge = authenticatedEdge();
    const h = harness();

    await quietly(() => h.deliver(connection(ALIAS_PEER_ID, BOB_KEY)));

    expectSealed(edge, h);
    expect(h.rooms()[0].peerKeyConflicts).toEqual([
      conflict(ALIAS_PEER_ID, BOB_KEY),
    ]);
  });

  test("a candidate names no key: it reaches its edge and changes no key", async () => {
    const edge = authenticatedEdge();
    const h = harness();

    await h.deliver({
      type: "candidate",
      candidate: { candidate: "candidate:1 1 udp 1 192.0.2.1 9 typ host" },
      fromPeerId: PEER_ID,
      // A field the server does not send; nothing reads a key from a candidate.
      fromPeerPublicKey: MALLORY_KEY,
      roomId: ROOM_ID,
      protocolVersion: 5,
    });

    expect(initiated).toEqual(["setCandidate"]);
    expect(edge.epc.withPeerPublicKey).toBe(BOB_KEY);
    expect(edge.rootKey.every((byte) => byte === 9)).toBe(true);
    expect(h.rooms()[0].peers).toEqual([
      { peerId: PEER_ID, peerPublicKey: BOB_KEY },
    ]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });

  test("a snapshot is refused if the member's edge authenticates while it is read", async () => {
    // The edge has not authenticated when the frame arrives, so the frame
    // passes where frames enter; its handshake completes during the
    // blacklist read, and the snapshot is refused before it is recorded.
    const edge = authenticatedEdge(false);
    const h = harness();
    onBlacklistLookup = () => {
      (edge.epc as { ratchetState?: unknown }).ratchetState = {
        rootKey: edge.rootKey,
      };
    };

    await quietly(() => h.deliver(snapshot(MALLORY_KEY)));

    expectSealed(edge, h);
    expect(h.rooms()[0].peerKeyConflicts).toEqual([
      conflict(PEER_ID, MALLORY_KEY),
    ]);
  });
});

describe("a frame naming the authenticated pair is handled as before", () => {
  test("description", async () => {
    authenticatedEdge();
    const h = harness();
    await h.deliver(description(BOB_KEY));
    expect(initiated).toEqual(["setDescription"]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });

  test("connection", async () => {
    authenticatedEdge();
    const h = harness();
    await h.deliver(connection(PEER_ID, BOB_KEY));
    expect(initiated).toEqual(["connectWithPeer"]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });

  test("peers delta", async () => {
    authenticatedEdge();
    const h = harness();
    await h.deliver(delta(BOB_KEY));
    expect(initiated).toEqual(["connectWithPeer"]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });

  test("peers snapshot", async () => {
    authenticatedEdge();
    const h = harness();
    await h.deliver(snapshot(BOB_KEY));
    expect(h.rooms()[0].knownPeers).toEqual([
      { peerId: PEER_ID, peerPublicKey: BOB_KEY },
    ]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });

  test("peerConnection introduction", async () => {
    authenticatedEdge();
    const h = harness();
    await h.deliver(introduction(BOB_KEY));
    expect(initiated).toEqual(["sendMessage"]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });

  test("another key for a peer id whose edge has not authenticated", async () => {
    authenticatedEdge(false);
    const h = harness();
    await h.deliver(connection(PEER_ID, MALLORY_KEY));
    expect(initiated).toEqual(["connectWithPeer"]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });
});

describe("where a roster record could change after the frame entered", () => {
  test("setPeer never changes the key of a peer id already on the roster", () => {
    // A delta or connection frame whose edge authenticates while it is
    // handled still dispatches setPeer before its connect is refused under
    // the room/peer lock. The roster entry it would replace is already there:
    // the edge recorded it when its transport connected.
    const h = harness();
    let rooms = h.rooms();
    rooms = roomSlice.default(
      rooms,
      roomSlice.setPeer({
        roomId: ROOM_ID,
        peerId: PEER_ID,
        peerPublicKey: MALLORY_KEY,
      }),
    );
    expect(rooms[0].peers).toEqual([
      { peerId: PEER_ID, peerPublicKey: BOB_KEY },
    ]);
  });
});
