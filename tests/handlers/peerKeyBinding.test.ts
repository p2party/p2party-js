import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  spyOn,
  test,
} from "bun:test";

import { createHash } from "node:crypto";

import { isDerivedPeerPair, peerIdOfKey } from "../../src/utils/peerIdentity";
import { MAX_PEER_KEY_CONFLICTS_PER_ROOM } from "../../src/utils/constants";
import { MAX_SIGNALING_ROOM_PEERS } from "../../src/utils/signalingBounds";

import type { BaseQueryApi } from "@reduxjs/toolkit/query";
import type { IRTCPeerConnection } from "../../src/api/webrtc/interfaces";
import type { ManagedRoom } from "../../src/reducers/roomSlice";

// SEC-SDK-3, every server frame that names a peer's key. A peer id is derived
// from its key (peerIdOfKey, the server's own derivation). A frame naming a
// pair that fails, whatever edges exist, is dropped whole where every server
// frame passes (handleWebSocketMessage, through peerKeyBinding): nothing is
// recorded, dialled, re-described or torn down, and the room's
// peerKeyConflicts says so once per (peer id, offered key). A frame naming
// derived pairs is handled as before.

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
const SELF_KEY = `${"00".repeat(31)}01`;
const BOB_KEY = "b0".repeat(32); // a member's key
const MALLORY_KEY = "e0".repeat(32); // a key a frame names instead
const GENERATION = "33333333-3333-4333-8333-333333333333";

// The derivation as the server writes it (p2party-server provisionalPeerId),
// computed here with node:crypto, independently of the SDK's own SHA-256.
const referencePeerId = (publicKey: string): string => {
  const bytes = createHash("sha256")
    .update("p2party/signaling/peer-id/v1\0")
    .update(publicKey, "hex")
    .digest();
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};
const SELF_PEER_ID = referencePeerId(SELF_KEY);
const PEER_ID = referencePeerId(BOB_KEY);
const MALLORY_PEER_ID = referencePeerId(MALLORY_KEY);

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
  /** How many actions of this type the handler dispatched. */
  dispatched: (type: string) => number;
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
  const types: string[] = [];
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
      types.push((action as { type: string }).type);
      rooms = roomSlice.default(rooms, action as never);
      return action;
    },
  } as unknown as BaseQueryApi;
  return {
    rooms: () => rooms,
    dispatched: (type) =>
      types.filter((candidate) => candidate === type).length,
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

const conflict = (peerId: string, offeredPublicKey: string) => ({
  peerId,
  offeredPublicKey,
  offeredKeyPeerId: referencePeerId(offeredPublicKey),
});

const description = (fromPeerPublicKey: string, fromPeerId = PEER_ID) => ({
  type: "description",
  description: { type: "offer", sdp: "v=0\r\n" },
  fromPeerId,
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

describe("the peer ids this module derives", () => {
  test("known answers, checked against the server's own function", () => {
    // Values computed from p2party-server provisionalPeerId's text.
    expect(peerIdOfKey("00".repeat(32))).toBe(
      "ba43d14f-5a86-4548-ad1f-b35a3915927c",
    );
    expect(
      peerIdOfKey(
        Array.from({ length: 32 }, (_, i) =>
          (i + 1).toString(16).padStart(2, "0"),
        ).join(""),
      ),
    ).toBe("68bc2ae4-81a1-4502-addb-5af7f5a30c2b");
    expect(peerIdOfKey("ff".repeat(32))).toBe(
      "246d28d5-5ac4-4f89-a2ba-b0d19756868e",
    );
  });

  test("agree with the reference derivation for random keys", () => {
    for (let i = 0; i < 256; i++) {
      const key = Buffer.from(
        crypto.getRandomValues(new Uint8Array(32)),
      ).toString("hex");
      expect(peerIdOfKey(key)).toBe(referencePeerId(key));
    }
  });

  test("a key that is not 64 lowercase hex characters has no peer id", () => {
    for (const key of [
      "FF".repeat(32),
      "ff".repeat(31),
      "ff".repeat(33),
      `${"ff".repeat(31)}fg`,
      42,
      undefined,
    ])
      expect(peerIdOfKey(key)).toBeUndefined();
    expect(isDerivedPeerPair(undefined, BOB_KEY)).toBe(false);
    expect(isDerivedPeerPair(PEER_ID.toUpperCase(), BOB_KEY)).toBe(false);
    expect(isDerivedPeerPair(PEER_ID, BOB_KEY)).toBe(true);
  });
});

describe("a server frame naming a peer id not derived from its key is dropped whole", () => {
  const cases: Array<[string, () => unknown]> = [
    ["description", () => description(MALLORY_KEY)],
    ["connection", () => connection(PEER_ID, MALLORY_KEY)],
    ["peers delta", () => delta(MALLORY_KEY)],
    ["peers snapshot", () => snapshot(MALLORY_KEY)],
    ["peerConnection introduction", () => introduction(MALLORY_KEY)],
  ];
  for (const [state, setUp] of [
    ["an authenticated edge", () => authenticatedEdge(true)],
    ["an edge still authenticating", () => authenticatedEdge(false)],
  ] as const)
    for (const [name, frame] of cases)
      test(`${name}, with ${state}: the edge, its ratchet and the roster key are untouched`, async () => {
        const edge = setUp();
        const h = harness();

        await quietly(async () => {
          await h.deliver(frame());
          await h.deliver(frame());
        });

        expect(edges).toEqual([edge.epc]);
        expect(edge.epc.withPeerPublicKey).toBe(BOB_KEY);
        expect(edge.epc.ratchetState?.rootKey).toBe(
          state === "an authenticated edge" ? edge.rootKey : undefined,
        );
        expect(edge.rootKey.every((byte) => byte === 9)).toBe(true);
        expect(initiated).toEqual([]);
        expect(h.rooms()[0].peers).toEqual([
          { peerId: PEER_ID, peerPublicKey: BOB_KEY },
        ]);
        expect(h.rooms()[0].knownPeers).toBeUndefined();
        expect(h.rooms()[0].peerKeyConflicts).toEqual([
          conflict(PEER_ID, MALLORY_KEY),
        ]);
      });

  test("with no edge at all, and the member's key under another peer id", async () => {
    const h = harness();
    await quietly(async () => {
      await h.deliver(connection(MALLORY_PEER_ID, BOB_KEY));
      await h.deliver(description(BOB_KEY, MALLORY_PEER_ID));
    });
    expect(initiated).toEqual([]);
    expect(h.rooms()[0].peerKeyConflicts).toEqual([
      conflict(MALLORY_PEER_ID, BOB_KEY),
    ]);
  });

  test("one lying member drops the whole roster", async () => {
    const h = harness();
    await quietly(() =>
      h.deliver({
        ...delta(BOB_KEY),
        peers: [
          { id: PEER_ID, publicKey: BOB_KEY, socketGeneration: GENERATION },
          {
            id: PEER_ID,
            publicKey: MALLORY_KEY,
            socketGeneration: GENERATION,
          },
        ],
      }),
    );
    expect(initiated).toEqual([]);
    expect(h.rooms()[0].peerKeyConflicts).toEqual([
      conflict(PEER_ID, MALLORY_KEY),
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

  test("an edge that authenticates while a frame is handled changes nothing", async () => {
    // The old rule depended on whether the edge had authenticated, so a frame
    // that entered before the handshake finished was checked again after
    // every await. The pair rule depends on the frame alone.
    const edge = authenticatedEdge(false);
    const h = harness();
    let lookups = 0;
    onBlacklistLookup = () => {
      lookups += 1;
      (edge.epc as { ratchetState?: unknown }).ratchetState = {
        rootKey: edge.rootKey,
      };
    };

    await quietly(() => h.deliver(snapshot(MALLORY_KEY)));

    expect(lookups).toBe(0);
    expect(h.rooms()[0].knownPeers).toBeUndefined();
    expect(h.rooms()[0].peerKeyConflicts).toEqual([
      conflict(PEER_ID, MALLORY_KEY),
    ]);
  });
});

describe("a frame naming derived pairs is handled as before", () => {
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

  test("a new member under its own derived id", async () => {
    const h = harness();
    await h.deliver(connection(MALLORY_PEER_ID, MALLORY_KEY));
    expect(initiated).toEqual(["connectWithPeer"]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
  });
});

describe("what a refused frame can cost (finding 2 of the review)", () => {
  // Every warning the handler printed, and every conflict it dispatched.
  const watch = () => {
    const warnings: unknown[][] = [];
    const warn = spyOn(console, "warn").mockImplementation((...args) => {
      warnings.push(args);
    });
    const error = spyOn(console, "error").mockImplementation(() => undefined);
    return {
      warnings,
      restore: () => {
        warn.mockRestore();
        error.mockRestore();
      },
    };
  };
  const conflictsDispatched = (h: Harness) =>
    h.dispatched(roomSlice.notePeerKeyConflict.type);

  test("a malformed or oversized pair is dropped and records nothing", async () => {
    const h = harness();
    const seen = watch();
    try {
      for (const frame of [
        // Not canonical peer ids: uppercase, too long, a frame-sized string.
        description(MALLORY_KEY, PEER_ID.toUpperCase()),
        description(MALLORY_KEY, `${PEER_ID}0`),
        description(MALLORY_KEY, "x".repeat(400_000)),
        // Not canonical keys.
        description(MALLORY_KEY.toUpperCase()),
        description("e0".repeat(31)),
        description("e".repeat(400_000)),
        { ...connection(PEER_ID, MALLORY_KEY), fromPeerId: 7 },
        { ...introduction(BOB_KEY), peer: "not a peer" },
        { ...delta(BOB_KEY), peers: [null] },
      ])
        await h.deliver(frame);
    } finally {
      seen.restore();
    }
    expect(initiated).toEqual([]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
    expect(conflictsDispatched(h)).toBe(0);
    expect(seen.warnings).toEqual([]);
  });

  test("a roster longer than MAX_SIGNALING_ROOM_PEERS is refused before it is read", async () => {
    const h = harness();
    const members = (lying: boolean) =>
      Array.from({ length: MAX_SIGNALING_ROOM_PEERS + 1 }, (_, i) => {
        const key = (i + 1).toString(16).padStart(64, "0");
        return {
          id: lying ? MALLORY_PEER_ID : referencePeerId(key),
          publicKey: key,
          socketGeneration: GENERATION,
        };
      });
    const seen = watch();
    try {
      // Derived members: read, each would be dialled.
      await h.deliver({ ...delta(BOB_KEY), peers: members(false) });
      // Lying members: read, the first would be recorded.
      await h.deliver({ ...delta(BOB_KEY), peers: members(true) });
    } finally {
      seen.restore();
    }
    expect(initiated).toEqual([]);
    expect(h.rooms()[0].peerKeyConflicts).toBeUndefined();
    expect(seen.warnings).toEqual([]);
  });

  test("one dispatch per refused frame and one fixed warning per recorded pair", async () => {
    const h = harness();
    const lying = (i: number) => ({
      id: PEER_ID,
      publicKey: (i + 1).toString(16).padStart(64, "0"),
      socketGeneration: GENERATION,
    });
    const frame = {
      ...delta(BOB_KEY),
      peers: [lying(0), lying(1), lying(2)],
    };
    const seen = watch();
    const counts: number[] = [];
    try {
      for (let round = 0; round < 5; round++) {
        const before = conflictsDispatched(h);
        await h.deliver(frame);
        counts.push(conflictsDispatched(h) - before);
      }
    } finally {
      seen.restore();
    }
    // Each delivery records the first pair not yet recorded, then none.
    expect(counts).toEqual([1, 1, 1, 0, 0]);
    expect(
      h.rooms()[0].peerKeyConflicts!.map((c) => c.offeredPublicKey),
    ).toEqual([lying(0), lying(1), lying(2)].map((member) => member.publicKey));
    expect(seen.warnings).toHaveLength(3);
    for (const warning of seen.warnings) {
      expect(warning).toEqual([
        "p2party: refused a signaling frame naming a peer id that is not derived from its key",
      ]);
    }
  });

  test("more than 64 distinct lying pairs leave the latest 64, every field fixed-length", async () => {
    const h = harness();
    const seen = watch();
    const offered = (i: number) => (i + 1).toString(16).padStart(64, "0");
    try {
      for (let i = 0; i <= MAX_PEER_KEY_CONFLICTS_PER_ROOM; i++)
        await h.deliver(connection(PEER_ID, offered(i)));
    } finally {
      seen.restore();
    }
    const kept = h.rooms()[0].peerKeyConflicts!;
    expect(kept).toHaveLength(MAX_PEER_KEY_CONFLICTS_PER_ROOM);
    expect(kept[0].offeredPublicKey).toBe(offered(1));
    expect(kept.at(-1)!.offeredPublicKey).toBe(
      offered(MAX_PEER_KEY_CONFLICTS_PER_ROOM),
    );
    for (const record of kept) {
      expect(Object.keys(record).sort()).toEqual([
        "offeredKeyPeerId",
        "offeredPublicKey",
        "peerId",
      ]);
      expect(record.peerId).toHaveLength(36);
      expect(record.offeredPublicKey).toHaveLength(64);
      expect(record.offeredKeyPeerId).toBe(
        referencePeerId(record.offeredPublicKey),
      );
    }
    // The pair pushed out is recorded again when it comes back.
    await quietly(() => h.deliver(connection(PEER_ID, offered(0))));
    expect(h.rooms()[0].peerKeyConflicts!.at(-1)!.offeredPublicKey).toBe(
      offered(0),
    );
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

describe("the peer id the server assigns this client", () => {
  // The login vectors of handleChallenge.test.ts: a seed, its public key and
  // a server nonce.
  const SEED =
    "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";
  const PUBLIC_KEY =
    "755c4cb9256ca7cdc4acfdc6cfeeda849017e5b9f9514e99191bd67e0b0d4276";
  const NONCE =
    "f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8d7d6d5d4d3d2d1";

  const login = async (assignedPeerId: string) => {
    const { setPeerData } = await import("../../src/reducers/keyPairSlice");
    const dispatched: string[] = [];
    const closes: unknown[][] = [];
    const ws = {
      readyState: 1,
      url: "wss://signal.example.org/ws",
      send: () => undefined,
      close: (...args: unknown[]) => {
        closes.push(args);
      },
    } as unknown as WebSocket;
    const api = {
      getState: () => ({
        keyPair: {
          peerId: "",
          challengeId: "",
          publicKey: PUBLIC_KEY,
          secretKey: SEED + PUBLIC_KEY,
          challenge: "",
          signature: "",
        },
        rooms: [],
        signalingServer: {
          isConnected: true,
          isEstablishingConnection: false,
          isVerified: false,
          serverUrl: "wss://signal.example.org/ws",
        },
      }),
      dispatch: (action: unknown) => {
        if (typeof action !== "function")
          dispatched.push((action as { type: string }).type);
        return action;
      },
    } as unknown as BaseQueryApi;
    const deliver = (frame: unknown) =>
      handleWebSocketMessage(
        { data: JSON.stringify(frame) } as MessageEvent,
        ws,
        api,
        () => true,
      );
    await deliver({
      type: "authChallenge",
      challenge: NONCE,
      protocolVersion: 5,
    });
    await deliver({
      type: "challenge",
      peerId: assignedPeerId,
      challengeId: "44444444-4444-4444-8444-444444444444",
      protocolVersion: 5,
    });
    return {
      adopted: dispatched.includes(setPeerData.type),
      closes,
    };
  };

  test("is adopted when it is derived from this client's key", async () => {
    expect(await login(referencePeerId(PUBLIC_KEY))).toEqual({
      adopted: true,
      closes: [],
    });
  });

  test("closes the socket when it is not", async () => {
    expect(await login(referencePeerId(BOB_KEY))).toEqual({
      adopted: false,
      closes: [[4002, "Signaling peer id is not derived from this key"]],
    });
  });
});
