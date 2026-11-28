import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  mock,
  test,
} from "bun:test";

import {
  claimRatchetGate,
  openRatchetGate,
  resetRatchetGate,
} from "../../src/handlers/ratchetGate";
import { FRAME_TYPE_RECEIPT } from "../../src/utils/constants";
import { untilTurns } from "../db/fakeClock";
import {
  FRAME_TYPE_IMMEDIATE_DISPOSITION,
  IMMEDIATE_RESUME_PROTOCOL,
} from "../../src/handlers/immediateDisposition";

import type {
  IRTCDataChannel,
  IRTCPeerConnection,
} from "../../src/api/webrtc/interfaces";
import type {
  ChunkLeafHash,
  MessageData,
  ReceiveSenderScope,
} from "../../src/db/types";

// SEC-SDK-4: when a peer opens a per-message channel naming a root, this side
// replays its have-set for that root as receipts. The replay asks the worker
// for the have-set of THIS edge's sender in THIS room only (the worker answers
// nothing for any other copy), and a scheduled room's cover lane never replays.

// handleOpenChannel reaches the Redux store, whose keyPair slice reads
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

const ROOM_ID = "00000000-0000-4000-8000-0000000000e1";
const PEER_ID = "00000000-0000-4000-8000-0000000000e2";
const SELF_PUBLIC_KEY = `${"00".repeat(31)}01`;
const PEER_PUBLIC_KEY = "ff".repeat(32);
const OTHER_PUBLIC_KEY = "ee".repeat(32);
const MERKLE_ROOT_HEX = "a7".repeat(64);

// What the worker would answer for MERKLE_ROOT_HEX, and every lookup made.
const realDb = { ...(await import("../../src/db/api")) };
const dbState: {
  leaves: ChunkLeafHash[];
  messageData: MessageData | undefined;
  lookups: Array<[string, ReceiveSenderScope]>;
} = { leaves: [], messageData: undefined, lookups: [] };

mock.module("../../src/db/api", () => ({
  ...realDb,
  getDBAllChunkLeafHashes: async (
    ...args: Parameters<typeof realDb.getDBAllChunkLeafHashes>
  ) => {
    if (args[0] !== MERKLE_ROOT_HEX)
      return realDb.getDBAllChunkLeafHashes(...args);
    dbState.lookups.push([args[0], args[1]]);
    return dbState.leaves;
  },
  getDBMessageData: async (
    ...args: Parameters<typeof realDb.getDBMessageData>
  ) =>
    args[0] === MERKLE_ROOT_HEX
      ? dbState.messageData
      : realDb.getDBMessageData(...args),
}));

afterAll(() => {
  mock.module("../../src/db/api", () => realDb);
});

let handleOpenChannel: (typeof import("../../src/handlers/handleOpenChannel"))["handleOpenChannel"];
let compileChannelMessageLabel: (typeof import("../../src/utils/channelLabel"))["compileChannelMessageLabel"];
let DEFAULT_ROOM_POLICY_V1: (typeof import("../../src/roomPolicy"))["DEFAULT_ROOM_POLICY_V1"];

beforeAll(async () => {
  await import("../../src/store");
  ({ handleOpenChannel } =
    await import("../../src/handlers/handleOpenChannel"));
  ({ compileChannelMessageLabel } =
    await import("../../src/utils/channelLabel"));
  ({ DEFAULT_ROOM_POLICY_V1 } = await import("../../src/roomPolicy"));
});

afterEach(() => {
  resetRatchetGate(ROOM_ID, PEER_ID);
  dbState.leaves = [];
  dbState.messageData = undefined;
  dbState.lookups = [];
});

const completeReceive = (fromPeerPublicKey: string): MessageData => ({
  roomId: ROOM_ID,
  timestamp: Date.now(),
  fromPeerId: PEER_ID,
  fromPeerPublicKey,
  channelLabel: "chat",
  hash: "cd".repeat(64),
  merkleRoot: MERKLE_ROOT_HEX,
  filename: "",
  messageType: 1,
  savedSize: 10,
  totalSize: 10,
});

const twoLeaves = (): ChunkLeafHash[] => [
  { chunkIndex: 0, leafHash: "10".repeat(64) },
  { chunkIndex: 1, leafHash: "11".repeat(64) },
];

const fakeApi = () =>
  ({
    dispatch: () => ({ unwrap: async () => undefined }),
    getState: () => ({
      keyPair: {
        peerId: "00000000-0000-4000-8000-000000000001",
        publicKey: SELF_PUBLIC_KEY,
        secretKey: "",
        challengeId: "",
        challenge: "",
        signature: "",
      },
      rooms: [
        {
          id: ROOM_ID,
          url: "e1".repeat(32),
          rtcConfig: { iceServers: [] },
          signalingActive: true,
          policy: DEFAULT_ROOM_POLICY_V1,
          peers: [{ peerId: PEER_ID, peerPublicKey: PEER_PUBLIC_KEY }],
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
    }),
  }) as unknown as Parameters<typeof handleOpenChannel>[1];

/**
 * Open, on an authenticated edge, the receiving end of a channel the peer
 * labelled with MERKLE_ROOT_HEX, and return every frame this side sent on it.
 * `coverLane` installs a cover runtime first, as a scheduled room's edge has.
 */
const openPeerChannel = async (
  coverLane: boolean,
  resumable = false,
): Promise<Uint8Array[]> => {
  const lease = claimRatchetGate(ROOM_ID, PEER_ID);
  openRatchetGate(ROOM_ID, PEER_ID, lease);
  const epc = {
    roomId: ROOM_ID,
    withPeerId: PEER_ID,
    withPeerPublicKey: PEER_PUBLIC_KEY,
    connectionState: "connected",
    ratchetGateLease: lease,
    ...(coverLane ? { coverRuntime: {}, coverChannels: new Set() } : {}),
    close: () => undefined,
  } as unknown as IRTCPeerConnection;
  const sent: Uint8Array[] = [];
  let state: RTCDataChannelState = "open";
  const channel = {
    label: await compileChannelMessageLabel("chat", MERKLE_ROOT_HEX),
    ...(resumable ? { protocol: IMMEDIATE_RESUME_PROTOCOL } : {}),
    binaryType: "blob",
    withPeerId: PEER_ID,
    roomIds: [ROOM_ID],
    bufferedAmount: 0,
    get readyState() {
      return state;
    },
    send: (data: ArrayBuffer) => {
      sent.push(new Uint8Array(data));
    },
    close: () => {
      state = "closed";
    },
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
  } as unknown as IRTCDataChannel;
  const opened = await handleOpenChannel(
    { channel, epc, roomId: ROOM_ID, dataChannels: [], incoming: resumable },
    fakeApi(),
  );
  (opened.onopen as () => void)();
  for (let i = 0; i < 50; i++) await Promise.resolve();
  await new Promise((resolve) => setTimeout(resolve, 20));
  return sent;
};

const receipts = (sent: Uint8Array[]): Uint8Array[] =>
  sent.filter((frame) => frame[0] === FRAME_TYPE_RECEIPT);

describe("the reconnect have-set replay answers only the sender of that transfer", () => {
  test("the lookup names this channel's room and the key this edge authenticated", async () => {
    dbState.leaves = twoLeaves();
    dbState.messageData = completeReceive(PEER_PUBLIC_KEY);

    const sent = await openPeerChannel(false);

    expect(dbState.lookups).toEqual([
      [
        MERKLE_ROOT_HEX,
        { roomId: ROOM_ID, fromPeerPublicKey: PEER_PUBLIC_KEY },
      ],
    ]);
    // Two chunk receipts, then the terminal message hash.
    expect(receipts(sent)).toHaveLength(3);
    expect(Array.from(receipts(sent)[2].subarray(1))).toEqual(
      Array.from({ length: 64 }, () => 0xcd),
    );
  });

  test("another sender's copy of the root never yields the terminal hash", async () => {
    // Even were the have-set answered, the message row names another sender.
    dbState.leaves = twoLeaves();
    dbState.messageData = completeReceive(OTHER_PUBLIC_KEY);

    const sent = await openPeerChannel(false);

    expect(receipts(sent)).toHaveLength(2);
  });

  test("a cover lane of a scheduled room never replays", async () => {
    dbState.leaves = twoLeaves();
    dbState.messageData = completeReceive(PEER_PUBLIC_KEY);

    const sent = await openPeerChannel(true);

    expect(dbState.lookups).toEqual([]);
    expect(receipts(sent)).toEqual([]);
  });
});

describe("the capability echo follows the replay", () => {
  // Review of item 1, point 5: a resuming sender waits for the echo, so the
  // echo must not precede any receipt of what this side holds.
  test("every replayed receipt goes out before the echo", async () => {
    dbState.leaves = Array.from({ length: 70 }, (_, chunkIndex) => ({
      chunkIndex,
      leafHash: (chunkIndex % 200).toString(16).padStart(2, "0").repeat(64),
    }));
    dbState.messageData = undefined;

    const sent = await openPeerChannel(false, true);
    // The replay paces itself; the echo is the last thing it sends.
    await untilTurns(() =>
      sent.some((frame) => frame[0] === FRAME_TYPE_IMMEDIATE_DISPOSITION),
    );

    const kinds = sent.map((frame) => frame[0]);
    expect(kinds.filter((kind) => kind === FRAME_TYPE_RECEIPT)).toHaveLength(
      70,
    );
    expect(kinds.at(-1)).toBe(FRAME_TYPE_IMMEDIATE_DISPOSITION);
    expect(
      kinds.filter((kind) => kind === FRAME_TYPE_IMMEDIATE_DISPOSITION),
    ).toHaveLength(1);
  });
});
