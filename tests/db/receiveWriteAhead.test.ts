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
import { installFakeClock } from "./fakeClock";
import {
  CHUNK_LEN,
  MAX_INCOMPLETE_RECEIVES_PER_SENDER,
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

describe("one sender key holds a bounded number of incomplete receives in a room", () => {
  const ROOM = "00000000-0000-4000-8000-0000000000c2";
  const OTHER_ROOM = "00000000-0000-4000-8000-0000000000c7";
  const KEY = "c3".repeat(32);
  const rootOf = (n: number) => n.toString(16).padStart(4, "0").repeat(32);
  // The first of two 5-byte chunks: the transfer stays incomplete.
  const firstChunk = (
    root: string,
    overrides: Partial<ReceiveChunk> = {},
  ): ReceiveChunk =>
    chunkOf(root, 0, 10, "c8".repeat(64), {
      realLen: 5,
      data: new Uint8Array(5).fill(1).buffer,
      storage: "indexeddb",
      ...overrides,
    });
  const fill = async () => {
    for (let n = 0; n < MAX_INCOMPLETE_RECEIVES_PER_SENDER; n++)
      expect(await store(firstChunk(rootOf(n)))).toMatchObject({
        stored: true,
      });
  };

  test("a further new transfer is refused with insufficient-quota and leaves nothing", async () => {
    await fill();
    const next = rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
    expect(await store(firstChunk(next))).toEqual({
      failure: "insufficient-quota",
    });
    const after = await rows();
    expect(after.messageData.some((row) => row.merkleRoot === next)).toBe(
      false,
    );
    expect(after.receiveActivity).toHaveLength(
      MAX_INCOMPLETE_RECEIVES_PER_SENDER,
    );
    // A transfer it holds still takes its next chunk.
    expect(
      await store(
        chunkOf(rootOf(0), 1, 10, "c8".repeat(64), {
          realLen: 5,
          data: new Uint8Array(5).fill(2).buffer,
          storage: "indexeddb",
        }),
      ),
    ).toMatchObject({ stored: true, complete: true });
    // Its completion frees a place.
    expect(await store(firstChunk(next))).toMatchObject({ stored: true });
  });

  test("the limit is per sender key and per room", async () => {
    await fill();
    const next = rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
    expect(
      await store(
        firstChunk(next, {
          fromPeerId: "00000000-0000-4000-8000-0000000000c9",
          fromPeerPublicKey: "c9".repeat(32),
        }),
      ),
    ).toMatchObject({ stored: true });
    expect(
      await store(
        firstChunk(rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER + 1), {
          roomId: OTHER_ROOM,
        }),
      ),
    ).toMatchObject({ stored: true });
    expect(
      await store(firstChunk(rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER + 2))),
    ).toEqual({ failure: "insufficient-quota" });
    expect(KEY).toBe(firstChunk(next).fromPeerPublicKey!);
    expect(ROOM).toBe(firstChunk(next).roomId);
  });

  test("a cancelled or expired transfer frees its place", async () => {
    const clock = installFakeClock();
    try {
      await fill();
      const next = rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
      expect(await store(firstChunk(next))).toEqual({
        failure: "insufficient-quota",
      });
      await callWorker("deleteReceiveTransfer", [rootOf(0)]);
      expect(await store(firstChunk(next))).toMatchObject({ stored: true });

      const last = rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER + 1);
      expect(await store(firstChunk(last))).toEqual({
        failure: "insufficient-quota",
      });
      // Every transfer goes quiet past the retention window and is swept
      // (in batches, the cancelled one's tombstone among them).
      const { INCOMPLETE_RECEIVE_RETENTION_MS } =
        await import("../../src/db/db.worker");
      clock.advance(INCOMPLETE_RECEIVE_RETENTION_MS + 1);
      let swept = 0;
      for (;;) {
        const batch = (await callWorker("sweepStaleReceives", [])) as string[];
        if (batch.length === 0) break;
        swept += batch.length;
      }
      expect(swept).toBe(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
      expect(await store(firstChunk(last))).toMatchObject({ stored: true });
    } finally {
      clock.restore();
    }
  });
});

describe("an incomplete receive's lifetime and its quota check", () => {
  test("a duplicate chunk does not renew an incomplete receive; a chunk that adds to it does", async () => {
    const clock = installFakeClock();
    try {
      const { INCOMPLETE_RECEIVE_RETENTION_MS } =
        await import("../../src/db/db.worker");
      const root = "ca".repeat(64);
      const totalSize = 3 * CHUNK_LEN;
      const hash = contentHash(totalSize);
      const chunk = (index: number) =>
        chunkOf(root, index, totalSize, hash, { storage: "indexeddb" });
      const lastActivityAt = async () =>
        (await rows()).receiveActivity.find((row) => row.merkleRoot === root)
          ?.lastActivityAt;
      const startedAt = clock.now();
      expect(await store(chunk(0))).toMatchObject({ stored: true });
      expect(await lastActivityAt()).toBe(startedAt);

      // A duplicate and a chunk past the window, just before expiry.
      clock.advance(INCOMPLETE_RECEIVE_RETENTION_MS - 1_000);
      expect(await store(chunk(0))).toMatchObject({ stored: false });
      expect(await lastActivityAt()).toBe(startedAt);
      // Index 70 under a 3-chunk total is refused outright; a 3-chunk file
      // has nothing past the window, so the far case is the earlier test's.
      await expect(store(chunk(70))).rejects.toThrow();
      expect(await lastActivityAt()).toBe(startedAt);

      // The transfer expires on its first chunk's time: its records go, and
      // a tombstone fences writes queued before the expiry.
      clock.advance(2_000);
      expect(await callWorker("sweepStaleReceives", [])).toEqual([root]);
      const after = await rows();
      expect(after.messageData).toEqual([]);
      expect(after.chunks).toEqual([]);
      expect(after.receiveActivity.map((row) => row.deletedAt)).toEqual([
        clock.now(),
      ]);

      // A chunk that adds to the have-set does renew a transfer.
      const other = "cd".repeat(64);
      const next = (index: number) =>
        chunkOf(other, index, totalSize, hash, { storage: "indexeddb" });
      expect(await store(next(0))).toMatchObject({ stored: true });
      clock.advance(1_000);
      expect(await store(next(1))).toMatchObject({ stored: true });
      expect(
        (await rows()).receiveActivity.find((row) => row.merkleRoot === other)
          ?.lastActivityAt,
      ).toBe(clock.now());
    } finally {
      clock.restore();
    }
  });

  test("the quota check asks for the bytes the first chunk adds, under the largest declared total", async () => {
    // Usage as Chromium charges it: an OPFS file at its logical size.
    const files = new Map<string, Uint8Array>();
    let quota = 2 * CHUNK_LEN;
    const usage = () =>
      [...files.values()].reduce((sum, file) => sum + file.length, 0);
    const { storage } = fakeOpfs(files, {
      estimate: async () => ({ quota, usage: usage() }),
    });
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { storage },
    });
    const root = "cb".repeat(64);
    const cell = (index: number) =>
      chunkOf(root, index, MAX_MESSAGE_SIZE, "cb".repeat(64), {
        realLen: CHUNK_LEN,
        data: new Uint8Array(CHUNK_LEN).fill(index & 0xff).buffer,
      });

    // A far chunk: within the free quota, past the window, so it adds
    // nothing at all to usage.
    expect(await store(cell(100_000))).toEqual({ deferred: true });
    expect(usage()).toBe(0);

    // Less free than one chunk: refused, naming the chunk's bytes.
    quota = CHUNK_LEN - 1;
    expect(await store(cell(0))).toEqual({
      failure: "insufficient-quota",
      requiredBytes: CHUNK_LEN,
      availableBytes: CHUNK_LEN - 1,
    });
    expect(usage()).toBe(0);

    // Room for one chunk: a 10 GiB transfer starts, and holds one chunk.
    quota = CHUNK_LEN;
    expect(await store(cell(0))).toMatchObject({
      stored: true,
      savedSize: CHUNK_LEN,
    });
    expect(usage()).toBe(CHUNK_LEN);
    await callWorker("closeReceiveFile", [root]);
  });

  test("the declared total is still the most a transfer can hold", async () => {
    const root = "cc".repeat(64);
    const totalSize = CHUNK_LEN + 100;
    const hash = contentHash(totalSize);
    const chunk = (index: number, overrides: Partial<ReceiveChunk> = {}) =>
      chunkOf(root, index, totalSize, hash, {
        storage: "indexeddb",
        ...overrides,
      });
    await expect(
      store(chunk(0, { totalSize: MAX_MESSAGE_SIZE + 1 })),
    ).rejects.toThrow("invalid receive chunk bounds");
    expect(await store(chunk(0))).toMatchObject({ stored: true });
    // A chunk past the declared total's last one is refused.
    await expect(store(chunk(2))).rejects.toThrow();
    expect(await store(chunk(1))).toMatchObject({
      stored: true,
      savedSize: totalSize,
      complete: true,
    });
  });
});

describe("an activity row keeps its room and sender key until it is deleted", () => {
  // Review of item 1, point 2: verification rebuilt the row without the key,
  // so a transfer that had started verifying stopped counting toward its
  // sender's MAX_INCOMPLETE_RECEIVES_PER_SENDER.
  const KEY = "c3".repeat(32);
  const ROOM = "00000000-0000-4000-8000-0000000000c2";
  const twoCells = (root: string, hash: string) => (index: number) =>
    chunkOf(root, index, CHUNK_LEN + 100, hash);
  const activity = async (root: string) =>
    (await rows()).receiveActivity.find((row) => row.merkleRoot === root);
  const expectIdentity = async (root: string) => {
    const row = await activity(root);
    expect(row).toBeDefined();
    expect(row!.fromPeerPublicKey).toBe(KEY);
    expect(row!.roomId).toBe(ROOM);
    return row!;
  };
  const completeAndVerify = async (
    root: string,
    hash: string,
    afterVerify?: () => Promise<void>,
  ) => {
    const chunk = twoCells(root, hash);
    expect(await store(chunk(0))).toMatchObject({ stored: true });
    const held = (await store(chunk(1))) as { verification?: string };
    expect(held.verification).toBeDefined();
    await expectIdentity(root);
    const verdict = await callWorker("verifyReceivedFile", [
      root,
      held.verification,
      "holder",
    ]);
    await afterVerify?.();
    return {
      verdict,
      outcome: await callWorker("settleReceivedFileVerification", [
        root,
        held.verification,
        true,
        "holder",
      ]),
    };
  };

  test("first chunk, verifying, integrity failed, complete, cancelled, expired", async () => {
    installOpfs(new Map());
    const clock = installFakeClock();
    try {
      // Verifying, then integrity failed: the whole-file hash is wrong.
      const failed = "d1".repeat(64);
      const first = await completeAndVerify(failed, "00".repeat(64), () =>
        expectIdentity(failed).then(() => undefined),
      );
      expect(first).toEqual({ verdict: "mismatch", outcome: "integrity" });
      const integrityFailed = await expectIdentity(failed);
      expect(integrityFailed.writeToken).toBeUndefined();
      expect(
        (await rows()).messageData.find((row) => row.merkleRoot === failed)
          ?.integrityFailed,
      ).toBe(true);

      // Complete: the row is deleted.
      const whole = "d2".repeat(64);
      expect(
        await completeAndVerify(whole, contentHash(CHUNK_LEN + 100)),
      ).toEqual({ verdict: "match", outcome: "complete" });
      expect(await activity(whole)).toBeUndefined();

      // Cancelled: the tombstone keeps them.
      const cancelled = "d3".repeat(64);
      expect(
        await store(twoCells(cancelled, contentHash(CHUNK_LEN + 100))(0)),
      ).toMatchObject({ stored: true });
      await expectIdentity(cancelled);
      await callWorker("deleteReceiveTransfer", [cancelled]);
      expect((await expectIdentity(cancelled)).deletedAt).toBeDefined();

      // Expired: so does its tombstone, until that expires in turn.
      const expired = "d4".repeat(64);
      expect(
        await store(twoCells(expired, contentHash(CHUNK_LEN + 100))(0)),
      ).toMatchObject({ stored: true });
      const { INCOMPLETE_RECEIVE_RETENTION_MS } =
        await import("../../src/db/db.worker");
      clock.advance(INCOMPLETE_RECEIVE_RETENTION_MS + 1);
      for (;;)
        if (
          ((await callWorker("sweepStaleReceives", [])) as unknown[]).length ===
          0
        )
          break;
      expect((await expectIdentity(expired)).deletedAt).toBeDefined();
      clock.advance(INCOMPLETE_RECEIVE_RETENTION_MS + 1);
      await callWorker("sweepStaleReceives", []);
      expect(await activity(expired)).toBeUndefined();
    } finally {
      clock.restore();
    }
  });

  test("transfers whose verification failed still count toward their sender's limit", async () => {
    // The reviewer's probe: before, 64 such transfers left 64 uncounted rows
    // and 64 more new transfers were admitted.
    installOpfs(new Map());
    const rootOf = (n: number) => n.toString(16).padStart(4, "0").repeat(32);
    for (let n = 0; n < MAX_INCOMPLETE_RECEIVES_PER_SENDER; n++)
      expect(
        (await completeAndVerify(rootOf(n), "00".repeat(64))).outcome,
      ).toBe("integrity");
    expect(
      await store(
        twoCells(
          rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER),
          "00".repeat(64),
        )(0),
      ),
    ).toEqual({ failure: "insufficient-quota" });
  }, 60_000);
});

describe("a sender's own abandoned receives do not silence it", () => {
  // Review of item 1, point 6: the per-sender limit refused everything from a
  // key whose 64 partials were orphaned here, chat text included, for a day.
  const ROOM = "00000000-0000-4000-8000-0000000000c2";
  const KEY = "c3".repeat(32);
  const rootOf = (n: number) =>
    (n + 0x100).toString(16).padStart(4, "0").repeat(32);
  const firstOfTwo = (root: string): ReceiveChunk =>
    chunkOf(root, 0, 10, "c8".repeat(64), {
      realLen: 5,
      data: new Uint8Array(5).fill(1).buffer,
      storage: "indexeddb",
    });
  const incomplete = async () =>
    (await rows()).receiveActivity.filter(
      (row) =>
        row.deletedAt === undefined &&
        row.roomId === ROOM &&
        row.fromPeerPublicKey === KEY,
    );
  // 64 incomplete receives, one stored chunk each, `stepMs` apart.
  const fill = async (clock?: ReturnType<typeof installFakeClock>) => {
    for (let n = 0; n < MAX_INCOMPLETE_RECEIVES_PER_SENDER; n++) {
      expect(await store(firstOfTwo(rootOf(n)))).toMatchObject({
        stored: true,
      });
      clock?.advance(1_000);
    }
  };

  test("a transfer whole in its first cell is delivered while the key holds its limit", async () => {
    const files = new Map<string, Uint8Array>();
    installOpfs(files);
    await fill();
    // A chat text: stored and complete in one call.
    const text = "e1".repeat(64);
    expect(
      await store(
        chunkOf(text, 0, 7, contentHash(7), {
          realLen: 7,
          data: new Uint8Array(7).fill(3).buffer,
          storage: "indexeddb",
        }),
      ),
    ).toMatchObject({ stored: true, complete: true });
    // A one-cell file whose hash is wrong: verified, failed, and left holding
    // nothing at all.
    const file = "e2".repeat(64);
    const held = (await store(
      chunkOf(file, 0, 9, "00".repeat(64), { realLen: 9 }),
    )) as { verification?: string };
    expect(held.verification).toBeDefined();
    expect(
      await callWorker("verifyReceivedFile", [file, held.verification, "h"]),
    ).toBe("mismatch");
    expect(
      await callWorker("settleReceivedFileVerification", [
        file,
        held.verification,
        true,
        "h",
      ]),
    ).toBe("integrity");
    expect(files.has(file)).toBe(false);
    expect((await rows()).chunks.some((row) => row.merkleRoot === file)).toBe(
      false,
    );
    expect(
      (await rows()).messageData.find((row) => row.merkleRoot === file)
        ?.savedSize,
    ).toBe(0);
  });

  test("a new file takes the longest-idle receive's place only past RECEIVE_DISPLACEMENT_IDLE_MS", async () => {
    const clock = installFakeClock();
    try {
      const { RECEIVE_DISPLACEMENT_IDLE_MS } =
        await import("../../src/utils/constants");
      const startedAt = clock.now();
      await fill(clock);
      const next = rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
      // While every receive is younger than the constant, all 64 are in
      // progress: the new one is refused and none is displaced.
      clock.advance(startedAt + RECEIVE_DISPLACEMENT_IDLE_MS - clock.now());
      expect(await store(firstOfTwo(next))).toEqual({
        failure: "insufficient-quota",
      });
      expect(await incomplete()).toHaveLength(
        MAX_INCOMPLETE_RECEIVES_PER_SENDER,
      );
      // One millisecond later the oldest has gone longer than that.
      clock.advance(1);
      expect(await store(firstOfTwo(next))).toMatchObject({ stored: true });
      const left = await incomplete();
      expect(left).toHaveLength(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
      expect(left.some((row) => row.merkleRoot === rootOf(0))).toBe(false);
      // It ended as an expiry ends a receive: records gone, a tombstone left,
      // and the next sweep reports it to the application with the others.
      const after = await rows();
      expect(
        after.messageData.some((row) => row.merkleRoot === rootOf(0)),
      ).toBe(false);
      expect(
        after.receiveActivity.find((row) => row.merkleRoot === rootOf(0))
          ?.deletedAt,
      ).toBeDefined();
      expect(await callWorker("sweepStaleReceives", [])).toEqual([rootOf(0)]);
    } finally {
      clock.restore();
    }
  });

  test("a receive that a write holds is never displaced", async () => {
    const clock = installFakeClock();
    try {
      const { RECEIVE_DISPLACEMENT_IDLE_MS } =
        await import("../../src/utils/constants");
      await fill(clock);
      clock.advance(RECEIVE_DISPLACEMENT_IDLE_MS + 1);
      // Every receive is idle past the constant; the given ones are held by a
      // write in progress (a live lease).
      const holdWrites = async (held: (root: string) => boolean) => {
        const db = await getDB();
        try {
          for (const row of await incomplete())
            await db.put("receiveActivity", {
              ...row,
              ...(held(row.merkleRoot)
                ? { writeToken: "w", leaseUntil: clock.now() + 60_000 }
                : { writeToken: undefined, leaseUntil: 0 }),
            });
        } finally {
          db.close();
        }
      };
      // All held: the new transfer is refused and none is displaced.
      await holdWrites(() => true);
      const next = rootOf(MAX_INCOMPLETE_RECEIVES_PER_SENDER);
      expect(await store(firstOfTwo(next))).toEqual({
        failure: "insufficient-quota",
      });
      expect(await incomplete()).toHaveLength(
        MAX_INCOMPLETE_RECEIVES_PER_SENDER,
      );
      // Only the idlest held: the next idlest gives way instead.
      await holdWrites((root) => root === rootOf(0));
      expect(await store(firstOfTwo(next))).toMatchObject({ stored: true });
      const left = (await incomplete()).map((row) => row.merkleRoot);
      expect(left).toContain(rootOf(0));
      expect(left).not.toContain(rootOf(1));
      // The displaced one is reported by the next sweep (and only once).
      expect(await callWorker("sweepStaleReceives", [])).toEqual([rootOf(1)]);
      expect(await callWorker("sweepStaleReceives", [])).toEqual([]);
    } finally {
      clock.restore();
    }
  });
});
