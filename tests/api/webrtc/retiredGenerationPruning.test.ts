import { afterEach, beforeAll, describe, expect, test } from "bun:test";
import { configureStore } from "@reduxjs/toolkit";

// The socket generations retired on a room's edges are forgotten when the
// room is left: through the real WebRTC endpoints a leave, a leave of every
// room but some, and a full disconnect (what a purge runs) each prune exactly
// the rooms they leave, including edges whose transport is already gone.

// The WebRTC API imports the Redux store, whose identity slice reads
// localStorage at module initialization.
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

await import("../../../src/store");

const LEFT_ROOM = "00000000-0000-4000-8000-0000000000e7";
const KEPT_ROOM = "00000000-0000-4000-8000-0000000000e8";
const PEERS = [
  "00000000-0000-4000-8000-0000000000e9",
  "00000000-0000-4000-8000-0000000000ea",
];
const G1 = "11111111-1111-4111-8111-111111111111";

type WebrtcApi = (typeof import("../../../src/api/webrtc"))["default"];
type Generations =
  typeof import("../../../src/api/webrtc/peerSocketGeneration");
let webrtcApi: WebrtcApi;
let generations: Generations;

beforeAll(async () => {
  ({ default: webrtcApi } = await import("../../../src/api/webrtc"));
  generations = await import("../../../src/api/webrtc/peerSocketGeneration");
});

afterEach(() => {
  for (const roomId of [LEFT_ROOM, KEPT_ROOM])
    generations.clearRetiredPeerSocketGenerationsForRoom(roomId);
});

const makeStore = () =>
  configureStore({
    reducer: { [webrtcApi.reducerPath]: webrtcApi.reducer },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware({
        serializableCheck: false,
        immutableCheck: false,
      }).concat(webrtcApi.middleware),
    enhancers: (defaults) => defaults({ autoBatch: { type: "tick" } }),
  });

/** Every edge of both rooms retired a generation; none has a transport now. */
const retireOnEveryEdge = (): void => {
  for (const roomId of [LEFT_ROOM, KEPT_ROOM])
    for (const peerId of PEERS)
      generations.markPeerSocketGenerationRetired(roomId, peerId, G1);
};

const remembers = (roomId: string): boolean[] =>
  PEERS.map((peerId) =>
    generations.isPeerSocketGenerationRetired(roomId, peerId, G1),
  );

describe("leaving a room forgets its retired socket generations", () => {
  test("a room leave forgets the room's edges and keeps the other room's", async () => {
    retireOnEveryEdge();
    await makeStore().dispatch(
      webrtcApi.endpoints.disconnectFromRoom.initiate(
        { roomId: LEFT_ROOM },
        { track: false },
      ) as never,
    );
    expect(remembers(LEFT_ROOM)).toEqual([false, false]);
    expect(remembers(KEPT_ROOM)).toEqual([true, true]);
  });

  test("leaving every room but one forgets all edges but that room's", async () => {
    retireOnEveryEdge();
    await makeStore().dispatch(
      webrtcApi.endpoints.disconnectFromAllRooms.initiate(
        { exceptionRoomIds: [KEPT_ROOM] },
        { track: false },
      ) as never,
    );
    expect(remembers(LEFT_ROOM)).toEqual([false, false]);
    expect(remembers(KEPT_ROOM)).toEqual([true, true]);
  });

  test("a full disconnect forgets every room's edges", async () => {
    retireOnEveryEdge();
    await makeStore().dispatch(
      webrtcApi.endpoints.disconnect.initiate(
        { alsoDeleteDB: false },
        { track: false },
      ) as never,
    );
    expect(remembers(LEFT_ROOM)).toEqual([false, false]);
    expect(remembers(KEPT_ROOM)).toEqual([false, false]);
  });
});
