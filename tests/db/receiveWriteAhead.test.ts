// SEC-SDK-2, the receiver's half, at the storage worker: a received file is
// never sized from the sender's declared total, and a chunk is stored only
// while it ends at most RECEIVE_WRITE_AHEAD_BYTES past the end of the
// contiguous prefix (the chunks held from index 0 without a gap). Driven
// through db.worker.ts's real `onmessage` handler over fake-indexeddb, with
// the in-memory OPFS of fakeOpfs.ts.
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  test,
} from "bun:test";
import { createHash } from "node:crypto";

import { getDB } from "../../src/db/src/getDB";
import { fakeOpfs } from "./fakeOpfs";
import {
  CHUNK_LEN,
  MAX_MESSAGE_SIZE,
  RECEIVE_WRITE_AHEAD_BYTES,
} from "../../src/utils/constants";

import type {
  MessageData,
  ReceiveChunk,
  ReceiveChunkStoreResult,
} from "../../src/db/types";
import type { FakeOpfsStats } from "./fakeOpfs";

const indexedDBBefore = (globalThis as unknown as { indexedDB: IDBFactory })
  .indexedDB;
const postMessageBefore = Object.getOwnPropertyDescriptor(
  globalThis,
  "postMessage",
);
const navigatorBefore = Object.getOwnPropertyDescriptor(
  globalThis,
  "navigator",
);
afterAll(() => {
  (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB =
    indexedDBBefore;
  if (postMessageBefore)
    Object.defineProperty(globalThis, "postMessage", postMessageBefore);
  else delete (globalThis as { postMessage?: unknown }).postMessage;
});
beforeEach(() => {
  (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB =
    new IDBFactory();
});
afterEach(() => {
  if (navigatorBefore)
    Object.defineProperty(globalThis, "navigator", navigatorBefore);
  else delete (globalThis as { navigator?: unknown }).navigator;
});

interface WorkerResponse {
  id: number;
  result?: unknown;
  error?: unknown;
}
let nextId = 1;
const pendingReplies = new Map<number, (reply: WorkerResponse) => void>();
const callWorker = async (method: string, args: unknown[]) => {
  await import("../../src/db/db.worker");
  (globalThis as unknown as { postMessage: (m: unknown) => void }).postMessage =
    (message: unknown) => {
      const reply = message as WorkerResponse;
      if (typeof reply.id !== "number") return; // a notice, not a reply
      pendingReplies.get(reply.id)?.(reply);
      pendingReplies.delete(reply.id);
    };
  const id = nextId++;
  const reply = new Promise<WorkerResponse>((resolve) =>
    pendingReplies.set(id, resolve),
  );
  await (
    globalThis as unknown as { onmessage: (e: MessageEvent) => Promise<void> }
  ).onmessage({ data: structuredClone({ id, method, args }) } as MessageEvent);
  const { result, error } = await reply;
  if (error !== undefined) throw new Error(String(error));
  return result;
};
const store = async (chunk: ReceiveChunk) =>
  (await callWorker("storeReceiveChunk", [chunk])) as ReceiveChunkStoreResult;

// The window in full chunks: 64.
const WINDOW_CHUNKS = RECEIVE_WRITE_AHEAD_BYTES / CHUNK_LEN;

// Byte k of a transfer is k mod 251, so every chunk's bytes differ from its
// neighbours'; the whole-file hash is of exactly those bytes.
const byteAt = (k: number) => k % 251;
const contentHash = (totalSize: number): string => {
  const hash = createHash("sha512");
  const block = new Uint8Array(CHUNK_LEN);
  for (let start = 0; start < totalSize; start += CHUNK_LEN) {
    const length = Math.min(CHUNK_LEN, totalSize - start);
    for (let k = 0; k < length; k++) block[k] = byteAt(start + k);
    hash.update(block.subarray(0, length));
  }
  return hash.digest("hex");
};

const chunkOf = (
  merkleRoot: string,
  index: number,
  totalSize: number,
  hash: string,
  overrides: Partial<ReceiveChunk> = {},
): ReceiveChunk => {
  const start = index * CHUNK_LEN;
  const length = Math.max(0, Math.min(CHUNK_LEN, totalSize - start));
  const data = new Uint8Array(length);
  for (let k = 0; k < length; k++) data[k] = byteAt(start + k);
  return {
    schemaVersion: 1,
    roomId: "00000000-0000-4000-8000-0000000000c2",
    fromPeerId: "00000000-0000-4000-8000-0000000000c3",
    fromPeerPublicKey: "c3".repeat(32),
    channelLabel: "chat",
    timestamp: 1_790_000_000_000,
    merkleRoot,
    hash,
    filename: "c2.bin",
    messageType: 2,
    chunkIndex: index,
    mimeType: "application/octet-stream",
    leafHash: (index % 200).toString(16).padStart(2, "0").repeat(64),
    realLen: length,
    totalSize,
    data: data.buffer,
    storage: "opfs",
    ...overrides,
  };
};

const installOpfs = (files: Map<string, Uint8Array>): FakeOpfsStats => {
  const { storage, stats } = fakeOpfs(files);
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { storage },
  });
  return stats;
};

const rows = async () => {
  const db = await getDB();
  try {
    return {
      messageData: await db.getAll("messageData"),
      chunks: await db.getAll("chunks"),
      receiveActivity: await db.getAll("receiveActivity"),
    };
  } finally {
    db.close();
  }
};
const messageRow = async (merkleRoot: string) => {
  const db = await getDB();
  try {
    return (await db.getFromIndex("messageData", "merkleRoot", merkleRoot)) as
      MessageData | undefined;
  } finally {
    db.close();
  }
};

// A small deterministic generator (mulberry32), so a failing order can be
// replayed from its seed.
const generator = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
};

describe("a received file stays within the write-ahead window of its prefix", () => {
  test("an honest transfer of a file four windows long is never refused", async () => {
    // What an honest immediate sender can put ahead of the prefix: its window
    // of SEND_RECEIPT_WINDOW (32) chunks plus one per stall, 32 stalls in
    // all; any order among them (the channel is unordered). Each step stores
    // either the furthest such chunk or one at random, so the file often
    // reaches the window's very end.
    const files = new Map<string, Uint8Array>();
    installOpfs(files);
    const root = "c4".repeat(64);
    const totalChunks = 4 * WINDOW_CHUNKS + 3;
    const totalSize = (totalChunks - 1) * CHUNK_LEN + 1_000;
    const hash = contentHash(totalSize);
    const random = generator(0x5ec2);
    const held = new Set<number>();
    let prefix = 0;
    let furthestAhead = 0;
    let verification: string | undefined;
    while (held.size < totalChunks) {
      const eligible: number[] = [];
      for (
        let index = prefix;
        index < Math.min(totalChunks, prefix + WINDOW_CHUNKS);
        index++
      )
        if (!held.has(index)) eligible.push(index);
      const index =
        random() < 0.5
          ? eligible[eligible.length - 1]
          : eligible[Math.floor(random() * eligible.length)];
      const result = await store(chunkOf(root, index, totalSize, hash));
      expect(result).toMatchObject({ stored: true });
      expect(result.deferred).toBeUndefined();
      held.add(index);
      while (held.has(prefix)) prefix++;
      // The file holds no byte past the prefix's end plus the window.
      const prefixEnd = Math.min(prefix * CHUNK_LEN, totalSize);
      const size = files.get(root)?.length ?? 0;
      expect(size - prefixEnd).toBeLessThanOrEqual(RECEIVE_WRITE_AHEAD_BYTES);
      furthestAhead = Math.max(furthestAhead, size - prefixEnd);
      if (held.size < totalChunks)
        expect((await messageRow(root))?.receiveManifest?.contiguous).toBe(
          prefix,
        );
      else verification = (result as { verification?: string }).verification;
    }
    // The bound was reached, so this transfer exercised it.
    expect(furthestAhead).toBe(RECEIVE_WRITE_AHEAD_BYTES);
    expect(
      await callWorker("verifyReceivedFile", [root, verification, "holder"]),
    ).toBe("match");
    expect(
      await callWorker("settleReceivedFileVerification", [
        root,
        verification,
        true,
        "holder",
      ]),
    ).toBe("complete");
    expect(files.get(root)?.length).toBe(totalSize);
  }, 120_000);

  test("a chunk past the window is not stored, and is once the prefix reaches it", async () => {
    const root = "c5".repeat(64);
    const totalSize = 200 * CHUNK_LEN;
    const hash = contentHash(totalSize);
    const chunk = (index: number) =>
      chunkOf(root, index, totalSize, hash, { storage: "indexeddb" });
    // Chunk 64 ends 65 chunks past an empty prefix: one chunk too far.
    expect(await store(chunk(WINDOW_CHUNKS))).toEqual({ deferred: true });
    // Chunk 63 ends exactly at the window's end.
    expect(await store(chunk(WINDOW_CHUNKS - 1))).toMatchObject({
      stored: true,
    });
    const { chunks } = await rows();
    expect(chunks.map((record) => record.chunkIndex)).toEqual([
      WINDOW_CHUNKS - 1,
    ]);
    // Chunk 0 moves the prefix one chunk: chunk 64 fits now, chunk 65 not.
    expect(await store(chunk(0))).toMatchObject({ stored: true });
    expect(await store(chunk(WINDOW_CHUNKS + 1))).toEqual({ deferred: true });
    expect(await store(chunk(WINDOW_CHUNKS))).toMatchObject({ stored: true });
    // Filling the gap moves the prefix past every chunk held beyond it.
    for (let index = 1; index < WINDOW_CHUNKS - 1; index++)
      expect(await store(chunk(index))).toMatchObject({ stored: true });
    expect((await messageRow(root))?.receiveManifest?.contiguous).toBe(
      WINDOW_CHUNKS + 1,
    );
    expect(await store(chunk(2 * WINDOW_CHUNKS))).toMatchObject({
      stored: true,
    });
  }, 60_000);

  test("one far chunk under the largest declared total reserves nothing", async () => {
    // The audit's proof: one 65,490-byte cell declaring 10 GiB made the
    // receiver size its file to 10 GiB.
    const files = new Map<string, Uint8Array>();
    const stats = installOpfs(files);
    const root = "c6".repeat(64);
    const far = chunkOf(root, 100_000, MAX_MESSAGE_SIZE, "c6".repeat(64), {
      realLen: CHUNK_LEN,
      data: new Uint8Array(CHUNK_LEN).buffer,
    });
    expect(await store(far)).toEqual({ deferred: true });
    // No file, no record, not even the transfer's activity row.
    expect(files.size).toBe(0);
    expect(stats.fileOpens).toEqual([]);
    expect(await rows()).toEqual({
      messageData: [],
      chunks: [],
      receiveActivity: [],
    });

    // Its first chunk is held, and the file is that chunk long.
    const first = chunkOf(root, 0, MAX_MESSAGE_SIZE, "c6".repeat(64), {
      realLen: CHUNK_LEN,
      data: new Uint8Array(CHUNK_LEN).fill(7).buffer,
    });
    expect(await store(first)).toMatchObject({
      stored: true,
      savedSize: CHUNK_LEN,
    });
    expect(files.get(root)?.length).toBe(CHUNK_LEN);
    expect(await store(far)).toEqual({ deferred: true });
    expect(files.get(root)?.length).toBe(CHUNK_LEN);
    expect((await rows()).chunks).toHaveLength(1);
    await callWorker("closeReceiveFile", [root]);
  });
});
