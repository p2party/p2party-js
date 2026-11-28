import { afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import { getMerkleRoot } from "../../src/cryptography/merkle";
import { PROOF_LEVEL_MAX_HASHES_PER_SLICE } from "../../src/utils/constants";
import { uint8ArrayToHex } from "../../src/utils/uint8array";

import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type { NewChunk } from "../../src/db/types";
import type { Room } from "../../src/reducers/roomSlice";

// Staging a message builds its Merkle root on the page's main thread, so the
// root is built in slices: N - 1 node hashes, at most
// PROOF_LEVEL_MAX_HASHES_PER_SLICE of them before the event loop gets the
// thread back, whatever the clock says. One synchronous root over 160,000
// leaves held the page for about 0.4 s, and every cover slot due meanwhile
// was missed. These tests run the real splitToChunks with its storage calls
// answered in memory, a clock that never moves, and a task that runs
// whenever the build hands the thread back.

// splitToChunks reads window.crypto; under Bun the Web Crypto API is a global
// but `window` is not.
(globalThis as unknown as { window: typeof globalThis }).window = globalThis;
// Its storage module reaches the Redux store, whose identity slice reads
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

const ROOM_ID = "00000000-0000-4000-8000-0000000000c4";
const TRANSFER_ID = "c4".repeat(32);
// Two full slices and a short third: 2 x cap + 2 node hashes.
const LEAF_COUNT = 2 * PROOF_LEVEL_MAX_HASHES_PER_SLICE + 3;

type Split = typeof import("../../src/utils/splitToChunks");
type DbApi = typeof import("../../src/db/api");
let splitToChunks: Split["splitToChunks"];
let dbApi: DbApi;
let module: LibCrypto;

beforeAll(async () => {
  module = await loadTestModule();
  await import("../../src/store");
  dbApi = await import("../../src/db/api");
  ({ splitToChunks } = await import("../../src/utils/splitToChunks"));
});

const restores: (() => void)[] = [];
afterEach(() => {
  while (restores.length > 0) restores.pop()!();
});

/** The staging rows, kept in memory where the database would keep them. */
const stagingInMemory = () => {
  const rows = new Map<number, NewChunk>();
  const deleted: string[] = [];
  const spies = [
    spyOn(dbApi, "setDBNewChunk").mockImplementation(async (chunk) => {
      rows.set(chunk.chunkIndex, chunk);
    }),
    spyOn(dbApi, "getDBNewChunk").mockImplementation(
      async (_transferId, chunkIndex) => {
        const row = rows.get(chunkIndex);
        return row && { ...row, data: row.data.slice(0) };
      },
    ),
    spyOn(dbApi, "deleteDBNewChunk").mockImplementation(
      async ({ transferId }) => {
        if (transferId) deleted.push(transferId);
      },
    ),
    spyOn(dbApi, "setDBChunk").mockImplementation(async () => undefined),
    spyOn(dbApi, "setDBRoomMessageData").mockImplementation(
      async () => undefined,
    ),
    spyOn(dbApi, "deleteReceiveTransfer").mockImplementation(
      // Called without a guard here, so it resolves to nothing.
      (async () => undefined) as never,
    ),
  ];
  restores.push(() => {
    for (const spy of spies) spy.mockRestore();
  });
  return { rows, deleted };
};

/** A browser quota that fits the staging, as navigator.storage reports it. */
const installStorageEstimate = (): void => {
  const before = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      storage: { estimate: async () => ({ quota: 2 ** 40, usage: 0 }) },
    },
  });
  restores.push(() => {
    if (before) Object.defineProperty(globalThis, "navigator", before);
    else delete (globalThis as { navigator?: unknown }).navigator;
  });
};

/** A clock that does not move: only the per-slice hash cap ends a slice. */
const freezeClock = (): void => {
  const now = spyOn(performance, "now").mockImplementation(() => 0);
  restores.push(() => now.mockRestore());
};

/**
 * The module with its node hashes counted and each one stamped with the
 * event-loop turn it ran in. A task posted the way any other page work is
 * posts itself again each time it runs, so two hashes with different stamps
 * had other work run between them.
 */
const observedBuild = (onHash?: (hashes: number) => void) => {
  const state = { hashes: 0, turn: 0, running: true };
  const stamps: number[] = [];
  const nextTurn = (): void => {
    const channel = new MessageChannel();
    channel.port1.onmessage = () => {
      channel.port1.close();
      channel.port2.close();
      state.turn += 1;
      if (state.running) nextTurn();
    };
    channel.port2.postMessage(null);
  };
  nextTurn();
  restores.push(() => {
    state.running = false;
  });
  const counted = new Proxy(module, {
    get(object, property, receiver) {
      if (property === "_sha512_init")
        return (statePtr: number) => {
          state.hashes += 1;
          stamps.push(state.turn);
          onHash?.(state.hashes);
          return object._sha512_init(statePtr);
        };
      return Reflect.get(object, property, receiver) as unknown;
    },
  });
  /** How many node hashes ran in each stretch between hand-backs. */
  const slices = (): number[] => {
    const sizes: number[] = [];
    stamps.forEach((stamp, index) => {
      if (index === 0 || stamp !== stamps[index - 1]) sizes.push(0);
      sizes[sizes.length - 1] += 1;
    });
    return sizes;
  };
  return { module: counted, state, slices };
};

const room = { id: ROOM_ID } as unknown as Room;
const api = () => {
  const dispatched: { type: string }[] = [];
  return {
    dispatched,
    api: {
      getState: () => ({
        keyPair: {
          peerId: "00000000-0000-4000-8000-0000000000c5",
          publicKey: "c5".repeat(32),
        },
      }),
      dispatch: (action: { type: string }) => {
        dispatched.push(action);
        return action;
      },
    } as never,
  };
};

const leavesOf = (rows: Map<number, NewChunk>): Uint8Array => {
  const leaves = new Uint8Array(rows.size * 64);
  for (const [index, row] of rows)
    leaves.set(Uint8Array.from(Buffer.from(row.leafHash, "hex")), index * 64);
  return leaves;
};

describe("staging builds the Merkle root in slices", () => {
  test("the root of a multi-slice message is built in slices that hand the thread back", async () => {
    const { rows } = stagingInMemory();
    installStorageEstimate();
    freezeClock();
    const build = observedBuild();
    const controller = new AbortController();

    const staged = await splitToChunks(
      "a message staged into enough cells for three slices",
      api().api,
      "chat",
      room,
      build.module,
      {
        transferId: TRANSFER_ID,
        signal: controller.signal,
        bindHash: () => undefined,
      },
      LEAF_COUNT,
    );

    expect(staged.totalChunks).toBe(LEAF_COUNT);
    // N - 1 node hashes, once, and none in a stretch longer than the cap.
    expect(build.state.hashes).toBe(LEAF_COUNT - 1);
    expect(build.slices()).toEqual([
      PROOF_LEVEL_MAX_HASHES_PER_SLICE,
      PROOF_LEVEL_MAX_HASHES_PER_SLICE,
      LEAF_COUNT - 1 - 2 * PROOF_LEVEL_MAX_HASHES_PER_SLICE,
    ]);
    // And the sliced tree is the tree.
    expect(staged.merkleRootHex).toBe(
      uint8ArrayToHex(await getMerkleRoot(leavesOf(rows), module)),
    );
  });

  test("an abort raised during the build stops it at the end of its slice", async () => {
    const { deleted } = stagingInMemory();
    installStorageEstimate();
    freezeClock();
    const controller = new AbortController();
    // Raised inside the second slice.
    const build = observedBuild((hashes) => {
      if (hashes === PROOF_LEVEL_MAX_HASHES_PER_SLICE + 1)
        controller.abort(new Error("Message transfer cancelled"));
    });
    const { api: dispatching, dispatched } = api();

    const staged = await splitToChunks(
      "a message whose staging is cancelled while its root is built",
      dispatching,
      "chat",
      room,
      build.module,
      {
        transferId: TRANSFER_ID,
        signal: controller.signal,
        bindHash: () => undefined,
      },
      LEAF_COUNT,
    );

    // The slice it was raised in finished; no further slice ran.
    expect(build.state.hashes).toBe(2 * PROOF_LEVEL_MAX_HASHES_PER_SLICE);
    expect(build.slices()).toEqual([
      PROOF_LEVEL_MAX_HASHES_PER_SLICE,
      PROOF_LEVEL_MAX_HASHES_PER_SLICE,
    ]);
    // Nothing is reported as staged, and the staging rows are dropped.
    expect(staged.totalChunks).toBe(0);
    expect(staged.merkleRootHex).toBe("");
    expect(deleted).toEqual([TRANSFER_ID]);
    expect(dispatched.at(-1)?.type).toBe("rooms/deleteMessage");
  });
});
