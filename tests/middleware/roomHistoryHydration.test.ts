import { afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { configureStore } from "@reduxjs/toolkit";

import type { Middleware, UnknownAction } from "@reduxjs/toolkit";
import type { MessageData } from "../../src/db/types";

// Opening a room loads its stored history into Redux in ONE reducer pass.
// One setMessage per stored message rescans the room's message list on every
// dispatch and notifies every subscriber each time: 8,000 messages took 20.8 s
// that way. The reducer's own behaviour is tested in roomSlice.test.ts; this
// file pins the listener's side of it, the dispatch itself.

// The listener imports the signaling API, which imports the Redux store,
// whose identity slice reads localStorage at module initialization.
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

const ROOM_ID = "00000000-0000-4000-8000-0000000000d5";
const ROOM_URL = "d5".repeat(32);
const SENDER_ID = "00000000-0000-4000-8000-0000000000d6";
const STORED_MESSAGES = 50;

type RoomSlice = typeof import("../../src/reducers/roomSlice");
type RoomListener =
  typeof import("../../src/middleware/roomListenerMiddleware");
type DbApi = typeof import("../../src/db/api");

let roomSlice: RoomSlice;
let createRoomListenerMiddleware: RoomListener["createRoomListenerMiddleware"];
let createRoomRosterReconciler: (typeof import("../../src/utils/roomRosterReconciler"))["createRoomRosterReconciler"];
let signalingServerReducer: (typeof import("../../src/reducers/signalingServerSlice"))["default"];
let dbApi: DbApi;

beforeAll(async () => {
  // Enter the store/API module cycle through its application root.
  await import("../../src/store");
  roomSlice = await import("../../src/reducers/roomSlice");
  ({ createRoomListenerMiddleware } =
    await import("../../src/middleware/roomListenerMiddleware"));
  ({ createRoomRosterReconciler } =
    await import("../../src/utils/roomRosterReconciler"));
  ({ default: signalingServerReducer } =
    await import("../../src/reducers/signalingServerSlice"));
  dbApi = await import("../../src/db/api");
});

const restores: (() => void)[] = [];
afterEach(() => {
  while (restores.length > 0) restores.pop()!();
});

const storedRow = (index: number): MessageData => ({
  transferId: index.toString(16).padStart(64, "0"),
  roomId: ROOM_ID,
  timestamp: 1_700_000_000_000 + index,
  fromPeerId: SENDER_ID,
  fromPeerPublicKey: "d6".repeat(32),
  channelLabel: "chat",
  hash: (index + 1).toString(16).padStart(128, "0"),
  merkleRoot: (index + 2).toString(16).padStart(128, "0"),
  filename: "txt",
  messageType: 1,
  savedSize: 10,
  totalSize: 10,
});

/**
 * The room reducer and the real listener, with the room's database rows held
 * in memory and every action the listener dispatches recorded.
 */
const openRoomWithStoredHistory = async () => {
  const spies = [
    spyOn(dbApi, "setDBUniqueRoom").mockImplementation(async () => undefined),
    spyOn(dbApi, "getDBRoomMessageData").mockImplementation(async () =>
      Array.from({ length: STORED_MESSAGES }, (_, index) => storedRow(index)),
    ),
  ];
  restores.push(() => {
    for (const spy of spies) spy.mockRestore();
  });
  const dispatched: UnknownAction[] = [];
  const recorder: Middleware = () => (next) => (action) => {
    dispatched.push(action as UnknownAction);
    return next(action);
  };
  // The reconciler never runs a timer of its own here.
  const reconciler = createRoomRosterReconciler({
    schedule: { setTimeout: () => 0, clearTimeout: () => undefined },
    delaysMs: [1],
    maxAttempts: 1,
  });
  const listener = createRoomListenerMiddleware(reconciler);
  const store = configureStore({
    reducer: {
      rooms: roomSlice.default,
      signalingServer: signalingServerReducer,
      keyPair: () => ({
        peerId: "00000000-0000-4000-8000-0000000000d7",
        publicKey: "d7".repeat(32),
        secretKey: "",
        challengeId: "",
        challenge: "",
        signature: "",
      }),
    },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware({
        serializableCheck: false,
        immutableCheck: false,
      })
        .prepend(recorder)
        .concat(listener.middleware),
    enhancers: (defaults) => defaults({ autoBatch: { type: "tick" } }),
  });
  restores.push(() => {
    listener.clearListeners();
  });

  store.dispatch(roomSlice.setRoom({ url: ROOM_URL, id: ROOM_ID }));
  // The open has run to its end once the room asks for its peers.
  for (
    let turn = 0;
    turn < 200 &&
    !dispatched.some(
      (action) =>
        roomSlice.setConnectingToPeers.match(action) &&
        action.payload.connectingToPeers,
    );
    turn++
  )
    await new Promise((resolve) => setImmediate(resolve));
  return { store, dispatched };
};

describe("opening a room hydrates its stored history once", () => {
  test("one hydrateRoomHistory for M stored messages, and no per-message setMessage", async () => {
    const { store, dispatched } = await openRoomWithStoredHistory();

    const hydrations = dispatched.filter((action) =>
      roomSlice.hydrateRoomHistory.match(action),
    );
    expect(hydrations).toHaveLength(1);
    expect(
      roomSlice.hydrateRoomHistory.match(hydrations[0]) &&
        hydrations[0].payload.messages.length,
    ).toBe(STORED_MESSAGES);
    expect(
      dispatched.filter((action) => roomSlice.setMessage.match(action)),
    ).toEqual([]);
    // Every stored message is now in the room.
    expect(store.getState().rooms[0].messages).toHaveLength(STORED_MESSAGES);
  });
});
