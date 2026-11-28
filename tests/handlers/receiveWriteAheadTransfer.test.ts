// SEC-SDK-2 end to end at the handler level: the real immediate sender
// (sendChunks for every pass, waitForTransferConfirmation between them, as
// the transfer loop in handleSendMessage.ts runs them) against the real
// receive queue, receive handler and db.worker handler over fake-indexeddb,
// on real sealed frames. The receiver stores a chunk only while it ends at
// most RECEIVE_WRITE_AHEAD_BYTES past the part of the file it holds from the
// start; these tests show honest transfers stay inside that, or recover from
// it, with the order the sender now uses.
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { createHash } from "node:crypto";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  spyOn,
  test,
} from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import { initRatchet, ratchetEncrypt } from "../../src/cryptography/ratchet";
import { getMerkleProof, getMerkleRoot } from "../../src/cryptography/merkle";
import { crypto_hash_sha512_BYTES } from "../../src/cryptography/interfaces";
import { hashMerkleLeafWasm } from "../../src/utils/leafHash";
import {
  deserializeMetadata,
  serializeMetadata,
} from "../../src/utils/metadata";
import { MessageType } from "../../src/utils/messageTypes";
import { createChunkReceiptToken } from "../../src/utils/receiptToken";
import { uint8ArrayToHex } from "../../src/utils/uint8array";
import { compileChannelMessageLabel } from "../../src/utils/channelLabel";
import { installFakeClock, untilTurns } from "../db/fakeClock";
import {
  CHUNK_LEN,
  MAX_INCOMPLETE_RECEIVES_PER_SENDER,
  MAX_RETRANSMITS,
  METADATA_LEN,
  PROOF_LEN,
  RECEIPT_WINDOW_FALLBACK_MS,
  RETRANSMIT_TIMEOUT_MS,
  RECEIVE_WRITE_AHEAD_BYTES,
} from "../../src/utils/constants";

import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type { RatchetState } from "../../src/cryptography/ratchet";
import type { BaseQueryApi } from "@reduxjs/toolkit/query";
import type {
  IRTCDataChannel,
  IRTCPeerConnection,
} from "../../src/api/webrtc/interfaces";
import type {
  NewChunk,
  ReceiveChunk,
  ReceiveChunkStoreResult,
} from "../../src/db/types";
import type { MessageChunkSealer } from "../../src/handlers/messageChunkCrypto";
import type { FakeClock } from "../db/fakeClock";

const globals = globalThis as unknown as {
  indexedDB: IDBFactory;
  postMessage?: unknown;
  localStorage?: unknown;
};
const indexedDBBefore = globals.indexedDB;
const postMessageBefore = Object.getOwnPropertyDescriptor(
  globalThis,
  "postMessage",
);
const localStorageBefore = Object.getOwnPropertyDescriptor(
  globalThis,
  "localStorage",
);

// The Redux store reads localStorage at module initialisation.
const memory = new Map<string, string>();
(globalThis as { localStorage?: unknown }).localStorage ??= {
  getItem: (key: string) => memory.get(key) ?? null,
  setItem: (key: string, value: string) => memory.set(key, value),
  removeItem: (key: string) => memory.delete(key),
  clear: () => memory.clear(),
  key: () => null,
  length: 0,
};

const { store } = await import("../../src/store");
const { deleteRoom, setRoom } = await import("../../src/reducers/roomSlice");
const { DEFAULT_ROOM_POLICY_V1 } = await import("../../src/roomPolicy");
const { normalizeRoomCapability } = await import("../../src/roomInvite");
const { enqueue } = await import("../../src/handlers/handleMessageQueueing");
const { replayHaveSet } = await import("../../src/handlers/haveSetReplay");
const { MAX_MESSAGE_CHANNELS_PER_EDGE } =
  await import("../../src/handlers/handleOpenChannel");
const { claimRatchetGate, openRatchetGate, resetRatchetGate } =
  await import("../../src/handlers/ratchetGate");
const { allowClassicalOnlyReceiveForTests } =
  await import("../../src/handlers/ratchetPersist");
const { sealChunkClassicalOnlyForTests } =
  await import("../../src/handlers/messageChunkCrypto");
const {
  OutboundMessage,
  SEND_RECEIPT_WINDOW,
  SEND_WINDOW_STALL_MS,
  edgeReceiptProgress,
  sendChunks,
  waitForTransferConfirmation,
} = await import("../../src/handlers/handleSendMessage");
const {
  clearTransfer,
  getAckedChunks,
  isTransferComplete,
  markChunkAcked,
  markTransferComplete,
} = await import("../../src/handlers/reconcile");

const ROOM = "00000000-0000-4000-8000-0000000000d1";
// The sender, as the receiver knows it.
const PEER = "00000000-0000-4000-8000-0000000000d2";
// The receiver, as the sender knows it.
const RECEIVER = "00000000-0000-4000-8000-0000000000d3";
// The sender's key, which the receiver records its chunks under.
const SENDER_KEY = "d2".repeat(32);
// The window in full chunks: 64.
const WINDOW_CHUNKS = RECEIVE_WRITE_AHEAD_BYTES / CHUNK_LEN;

let module: LibCrypto;
beforeAll(async () => {
  module = await loadTestModule();
  store.dispatch(
    setRoom({
      url: normalizeRoomCapability("d1".repeat(32)),
      id: ROOM,
      rtcConfig: {},
      policy: DEFAULT_ROOM_POLICY_V1,
    }),
  );
});

// ── the real worker, replies routed by id so calls may overlap ───────────────

interface WorkerResponse {
  id: number;
  result?: unknown;
  error?: unknown;
}
let nextId = 1;
const pendingReplies = new Map<number, (reply: WorkerResponse) => void>();
const callWorker = async (
  method: string,
  args: unknown[],
): Promise<unknown> => {
  await import("../../src/db/db.worker");
  (globalThis as unknown as { postMessage: (m: unknown) => void }).postMessage =
    (message: unknown) => {
      const reply = structuredClone(message) as WorkerResponse;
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

// The receive path's storage, every store's chunk and answer recorded. A
// test may hold the first store at `firstStore` until it opens it.
const storage = (firstStore?: Promise<void>, failOnce?: number) => {
  const results: ReceiveChunkStoreResult[] = [];
  const stored: number[] = [];
  let failed = false;
  return {
    results,
    stored,
    deferred: () => results.filter((result) => result.deferred).length,
    dependencies: {
      beforeRatchetCommit: async () => undefined,
      storeReceiveChunk: async (chunk: ReceiveChunk) => {
        stored.push(chunk.chunkIndex);
        if (stored.length === 1) await firstStore;
        if (chunk.chunkIndex === failOnce && !failed) {
          // The device fails this one write; the chunk is not stored.
          failed = true;
          const failure = { failure: "storage-failed" as const };
          results.push(failure);
          return failure;
        }
        const result = (await callWorker("storeReceiveChunk", [
          chunk,
        ])) as ReceiveChunkStoreResult;
        results.push(result);
        return result;
      },
      verifyReceivedFile: async (
        merkleRoot: string,
        token: string,
        holder: string,
      ) =>
        (await callWorker("verifyReceivedFile", [
          merkleRoot,
          token,
          holder,
        ])) as never,
      settleReceivedFileVerification: async (
        merkleRoot: string,
        token: string,
        commit: boolean,
        holder: string,
      ) =>
        (await callWorker("settleReceivedFileVerification", [
          merkleRoot,
          token,
          commit,
          holder,
        ])) as never,
      abortReceivedFileVerification: async (
        merkleRoot: string,
        token: string,
        holder: string,
      ): Promise<undefined> => {
        await callWorker("abortReceivedFileVerification", [
          merkleRoot,
          token,
          holder,
        ]);
        return undefined;
      },
      closeReceiveFile: async (merkleRoot: string) => {
        await callWorker("closeReceiveFile", [merkleRoot]);
      },
    },
  };
};

// ── a file of full chunks, staged as the sender stages it ────────────────────

const rand = (n: number): Uint8Array =>
  crypto.getRandomValues(new Uint8Array(n));

const buildFile = async (chunks: number) => {
  const lengths = Array.from({ length: chunks }, (_, i) =>
    i < chunks - 1 ? CHUNK_LEN : 1_000,
  );
  const padded = lengths.map(() => rand(CHUNK_LEN));
  const leafHashes = padded.map((data) => hashMerkleLeafWasm(data, module));
  const leaves = new Uint8Array(chunks * crypto_hash_sha512_BYTES);
  leafHashes.forEach((leaf, i) => leaves.set(leaf, i * leaf.length));
  const root = await getMerkleRoot(leaves, module);
  const totalSize = lengths.reduce((sum, length) => sum + length, 0);
  const real = createHash("sha512");
  padded.forEach((data, i) => real.update(data.subarray(0, lengths[i])));
  const hash = Uint8Array.from(real.digest());
  const rows = new Map<number, NewChunk>();
  const receipts: string[] = [];
  for (let i = 0; i < chunks; i++) {
    const receipt = await createChunkReceiptToken(root, i, leafHashes[i]);
    receipts.push(uint8ArrayToHex(receipt));
    rows.set(i, {
      transferId: "",
      hash: uint8ArrayToHex(hash),
      merkleRoot: uint8ArrayToHex(root),
      chunkIndex: i,
      leafHash: uint8ArrayToHex(leafHashes[i]),
      receiptToken: receipts[i],
      metadata: serializeMetadata({
        schemaVersion: 1,
        messageType: MessageType.ImagePNG,
        hash,
        totalSize,
        date: new Date(1),
        name: "d1.bin",
        chunkStartIndex: 0,
        chunkEndIndex: lengths[i],
        chunkIndex: i,
      }).buffer as ArrayBuffer,
      merkleProof: (
        await getMerkleProof(leaves, leafHashes[i], module, PROOF_LEN)
      ).buffer as ArrayBuffer,
      data: padded[i].buffer as ArrayBuffer,
    });
  }
  return {
    root,
    rootHex: uint8ArrayToHex(root),
    hash,
    hashHex: uint8ArrayToHex(hash),
    totalSize,
    chunks,
    leaves,
    rows,
    receipts,
  };
};
type File = Awaited<ReturnType<typeof buildFile>>;

// The sender's staged message: a fresh one is what a reloaded page builds
// from the same durable rows.
const outbound = (file: File, transferId: string) => {
  const message = new OutboundMessage({
    transferId,
    hashHex: file.hashHex,
    merkleRoot: file.root,
    totalChunks: file.chunks,
    chunkHashes: file.leaves,
    merkleModule: module,
    store: {
      get: async (_id, index) => {
        const row = file.rows.get(index);
        return row ? structuredClone({ ...row, transferId }) : undefined;
      },
      put: async () => undefined,
    },
  });
  restores.push(() => message.close());
  return message;
};

const api = {
  dispatch: store.dispatch,
  getState: store.getState,
} as unknown as BaseQueryApi;

// ── one connection between the sender and the receiver ───────────────────────

// A fresh ratchet pair and receive queue, as a new connection has: the old
// connection's frames in flight are lost with it.
const connect = async (
  file: File,
  transferId: string,
  dependencies: ReturnType<typeof storage>["dependencies"],
  options: {
    hold?: (index: number) => boolean;
    /** True to lose this receipt of a chunk on its way to the sender. */
    loseReceipt?: (index: number) => boolean;
  } = {},
) => {
  resetRatchetGate(ROOM, PEER);
  const seed = rand(32);
  const bob = initRatchet(seed, false, null, module);
  const alice: RatchetState = initRatchet(
    Uint8Array.from(seed),
    true,
    bob.dhSelfPub,
    module,
  );
  const lease = claimRatchetGate(ROOM, PEER);
  const epc = {
    withPeerId: PEER,
    withPeerPublicKey: SENDER_KEY,
    ratchetState: bob,
    messageKeyCache: new Map<string, Uint8Array>(),
    ratchetGateLease: lease,
  } as unknown as IRTCPeerConnection;
  allowClassicalOnlyReceiveForTests(epc);
  openRatchetGate(ROOM, PEER, lease);

  const receiving = new AbortController();
  const queue: Uint8Array[] = [];
  const seen = new Set<string>();
  const draining = { value: false };
  const receiptIndex = new Map(file.receipts.map((token, i) => [token, i]));
  const messageListeners = new Set<() => void>();
  // What the receiver sends back on the channel: a chunk receipt marks that
  // chunk acknowledged, the file's hash completes the transfer, as the
  // sender's receipt handler does; any frame is activity on the channel.
  const receiverChannel = {
    label: "d1",
    readyState: "open",
    bufferedAmount: 0,
    send: (data: ArrayBuffer) => {
      const frame = uint8ArrayToHex(new Uint8Array(data).subarray(1));
      const index = receiptIndex.get(frame);
      if (index !== undefined && !options.loseReceipt?.(index))
        markChunkAcked(ROOM, RECEIVER, transferId, index);
      if (frame === file.hashHex)
        markTransferComplete(ROOM, RECEIVER, transferId);
      for (const listener of [...messageListeners]) listener();
    },
  } as unknown as IRTCDataChannel;
  let overflow = 0;
  let deepest = 0;
  const deliver = (frame: Uint8Array) => {
    deepest = Math.max(deepest, queue.length + 1);
    if (
      !enqueue(
        frame,
        queue,
        seen,
        draining,
        api,
        ROOM,
        PEER,
        "chat",
        file.rootHex,
        file.root,
        receiverChannel,
        epc,
        module,
        receiving.signal,
        dependencies,
      )
    )
      overflow += 1;
  };

  // Each sealed cell is tagged with its chunk index (read from its plaintext
  // before sealing) so a test can hold one back.
  const sends: number[] = [];
  const held: Array<{ index: number; frame: Uint8Array }> = [];
  let sealedIndex = -1;
  const sealer: MessageChunkSealer = {
    seal: (chunk, root) => {
      sealedIndex = deserializeMetadata(
        chunk.subarray(0, METADATA_LEN),
      ).chunkIndex;
      const { messageKey, header } = ratchetEncrypt(alice, module);
      return sealChunkClassicalOnlyForTests(
        messageKey,
        header,
        chunk,
        root,
        module,
      );
    },
    wipe: () => undefined,
  };
  const senderChannel = {
    label: await compileChannelMessageLabel("chat", file.rootHex),
    readyState: "open" as RTCDataChannelState,
    bufferedAmount: 0,
    bufferedAmountLowThreshold: 0,
    addEventListener: (type: string, listener: () => void) => {
      if (type === "message") messageListeners.add(listener);
    },
    removeEventListener: (type: string, listener: () => void) => {
      if (type === "message") messageListeners.delete(listener);
    },
    send: (data: ArrayBuffer) => {
      const frame = new Uint8Array(data.slice(0));
      sends.push(sealedIndex);
      if (options.hold?.(sealedIndex)) held.push({ index: sealedIndex, frame });
      else deliver(frame);
    },
  } as unknown as IRTCDataChannel;
  return {
    sealer,
    senderChannel,
    sends,
    held,
    overflow: () => overflow,
    /** The most frames the receiver held undrained at once. */
    deepest: () => deepest,
    /**
     * The receiver's resume on this connection, as handleOpenChannel runs it
     * when the transfer's channel opens: the receipt of every chunk it holds.
     */
    replay: () =>
      replayHaveSet(
        receiverChannel,
        file.root,
        file.rootHex,
        { roomId: ROOM, fromPeerPublicKey: SENDER_KEY },
        {
          getLeafHashes: async (root, sender) =>
            (await callWorker("getDBAllChunkLeafHashes", [
              root,
              sender,
            ])) as never,
          getMessageData: async (root) =>
            (await callWorker("getDBMessageData", [root])) as never,
        },
      ),
    /** The receiver has frames to process or is processing one. */
    busy: () => draining.value || queue.length > 0,
    /** Deliver the frames held back, in the order they were sent. */
    release: () => {
      for (const { frame } of held.splice(0)) deliver(frame);
    },
    /** The connection ends: frames not yet processed are lost. */
    close: () => receiving.abort(),
    /** The sender's end of the channel closes. */
    closeSender: () => {
      (senderChannel as { readyState: RTCDataChannelState }).readyState =
        "closed";
    },
  };
};

// The sender's loop for one connection, as handleSendMessage's runTransfer
// runs it: a pass, then up to MAX_RETRANSMITS confirmation waits each
// followed by a pass over the reals not acknowledged. `firstPass` is "all"
// for a send's first pass and a reloaded sender's resume, "unacknowledged"
// for a resume onto a replacement connection.
const runPasses = async (
  wire: Awaited<ReturnType<typeof connect>>,
  message: InstanceType<typeof OutboundMessage>,
  transferId: string,
  /**
   * "all": a send's first pass, and a reloaded sender's outbox resume. "resume":
   * onto a replacement connection, where runTransfer goes straight to its
   * confirmation wait and then sends the reals not acknowledged.
   */
  firstPass: "all" | "resume",
  signal?: AbortSignal,
) => {
  let passes = 0;
  if (firstPass === "all") {
    await sendChunks(
      wire.senderChannel,
      wire.sealer,
      message,
      signal,
      undefined,
      edgeReceiptProgress(ROOM, RECEIVER, transferId),
    );
    passes = 1;
  }
  for (let retries = 0; retries < MAX_RETRANSMITS; retries++) {
    const confirmation = await waitForTransferConfirmation(
      message,
      wire.senderChannel,
      ROOM,
      RECEIVER,
      retries,
      signal,
    );
    if (confirmation.done) return { done: true, passes };
    // Every chunk acknowledged and the receiver silent: nothing to resend.
    if (confirmation.verifying) break;
    await sendChunks(
      wire.senderChannel,
      wire.sealer,
      message,
      signal,
      getAckedChunks(ROOM, RECEIVER, transferId),
      edgeReceiptProgress(ROOM, RECEIVER, transferId),
    );
    passes += 1;
  }
  return { done: isTransferComplete(ROOM, RECEIVER, transferId), passes };
};

// Moves the fake clock in steps while `pending` runs, and only while nothing
// but time is awaited: no worker call is answered yet and the receiver has no
// frame to process. Time passes only while everything waits on it.
const settle = async () => {
  for (let round = 0; round < 4; round++) {
    await crypto.subtle.digest("SHA-512", new Uint8Array(64));
    for (let turn = 0; turn < 50; turn++)
      await new Promise((resolve) => setImmediate(resolve));
  }
};
const drive = async <T>(
  clock: FakeClock,
  busy: () => boolean,
  pending: Promise<T>,
): Promise<T> => {
  let finished = false;
  const result = pending.finally(() => {
    finished = true;
  });
  while (!finished) {
    await settle();
    if (!finished && !busy() && pendingReplies.size === 0)
      clock.advance(RECEIPT_WINDOW_FALLBACK_MS);
  }
  return result;
};

const restores: Array<() => void> = [];
beforeEach(() => {
  globals.indexedDB = new IDBFactory();
});
afterEach(() => {
  while (restores.length > 0) restores.pop()!();
  resetRatchetGate(ROOM, PEER);
});
afterAll(() => {
  store.dispatch(deleteRoom(ROOM));
  globals.indexedDB = indexedDBBefore;
  if (postMessageBefore)
    Object.defineProperty(globalThis, "postMessage", postMessageBefore);
  else delete globals.postMessage;
  if (localStorageBefore)
    Object.defineProperty(globalThis, "localStorage", localStorageBefore);
  else delete globals.localStorage;
});

const transferIdFor = (name: string) => {
  const transferId = `d1-${name}`;
  restores.push(() => clearTransfer(ROOM, RECEIVER, transferId));
  return transferId;
};

const heldWhole = async (file: File) =>
  (
    (await callWorker("getDBMessageData", [file.rootHex])) as
      { savedSize: number; totalSize: number } | undefined
  )?.savedSize === file.totalSize;

describe("an honest immediate transfer and the receiver's write-ahead bound", () => {
  test("frames queued behind a slow store are stored in the order they came", async () => {
    // A sender's cells arrive in file order; the receive queue must store
    // them in that order, or a backlog's oldest frame waits under newer ones
    // while the prefix stands still. Sent with no receipt window, so every
    // cell is queued while the first store is held.
    const file = await buildFile(24);
    const transferId = transferIdFor("fifo");
    let open!: () => void;
    const io = storage(
      new Promise<void>((resolve) => {
        open = resolve;
      }),
    );
    const wire = await connect(file, transferId, io.dependencies);
    await sendChunks(
      wire.senderChannel,
      wire.sealer,
      outbound(file, transferId),
    );
    expect(wire.sends).toHaveLength(file.chunks);
    open();
    await untilTurns(() => io.results.length === file.chunks);
    expect(io.stored).toEqual(Array.from({ length: file.chunks }, (_, i) => i));
    expect(io.deferred()).toBe(0);
  }, 60_000);

  test("a file three windows long goes through in one pass with no chunk refused", async () => {
    const file = await buildFile(3 * WINDOW_CHUNKS + 5);
    const transferId = transferIdFor("whole");
    const io = storage();
    const wire = await connect(file, transferId, io.dependencies);
    const outcome = await runPasses(
      wire,
      outbound(file, transferId),
      transferId,
      "all",
    );
    expect(outcome).toEqual({ done: true, passes: 1 });
    expect(io.deferred()).toBe(0);
    expect(wire.overflow()).toBe(0);
    expect(wire.sends).toEqual(
      Array.from({ length: file.chunks }, (_, i) => i),
    );
    expect(await heldWhole(file)).toBe(true);
  }, 120_000);

  // Review of item 1, point 1: one missing acknowledgement costs one stall
  // interval in the whole transfer, not one per later cell. Each case runs a
  // file of three windows on the fake clock and states the simulated time it
  // took and the frames it sent.
  const LOST = 5; // the chunk whose acknowledgement goes missing
  const THREE_WINDOWS = 3 * WINDOW_CHUNKS + 5;
  const timed = async (
    name: string,
    io: ReturnType<typeof storage>,
    options: Parameters<typeof connect>[3] = {},
  ) => {
    const clock = installFakeClock();
    restores.push(clock.restore);
    const file = await buildFile(THREE_WINDOWS);
    const transferId = transferIdFor(name);
    const wire = await connect(file, transferId, io.dependencies, options);
    const startedAt = clock.now();
    const outcome = await drive(
      clock,
      () => wire.busy(),
      runPasses(wire, outbound(file, transferId), transferId, "all"),
    );
    expect(outcome.done).toBe(true);
    expect(io.deferred()).toBe(0);
    expect(wire.overflow()).toBe(0);
    expect(await heldWhole(file)).toBe(true);
    return { file, wire, outcome, elapsed: clock.now() - startedAt };
  };
  // The fake clock moves in RECEIPT_WINDOW_FALLBACK_MS steps while idle.
  const STEP_SLACK = 2 * RECEIPT_WINDOW_FALLBACK_MS;

  test("a chunk lost in transit costs one stall and one resend", async () => {
    let lost = false;
    const run = await timed("lost-frame", storage(), {
      hold: (index) => {
        if (index !== LOST || lost) return false;
        lost = true;
        return true;
      },
    });
    expect(run.outcome.passes).toBe(1);
    expect(run.elapsed).toBeLessThanOrEqual(SEND_WINDOW_STALL_MS + STEP_SLACK);
    // n + 1 frames: the lost one went out again once, after cell 36, the
    // last cell inside the window from it.
    expect(run.wire.sends).toHaveLength(run.file.chunks + 1);
    expect(run.wire.sends[LOST + SEND_RECEIPT_WINDOW]).toBe(LOST);
  }, 120_000);

  test("the receiver fails to store one chunk once: one stall, one resend", async () => {
    const quiet = spyOn(console, "error").mockImplementation(() => undefined);
    restores.push(() => quiet.mockRestore());
    const run = await timed("store-fails", storage(undefined, LOST));
    expect(run.outcome.passes).toBe(1);
    expect(run.elapsed).toBeLessThanOrEqual(SEND_WINDOW_STALL_MS + STEP_SLACK);
    expect(run.wire.sends).toHaveLength(run.file.chunks + 1);
  }, 120_000);

  test("the sender loses one receipt once: one stall, one resend", async () => {
    let lost = false;
    const run = await timed("receipt-lost", storage(), {
      loseReceipt: (index) => {
        if (index !== LOST || lost) return false;
        lost = true;
        return true;
      },
    });
    expect(run.outcome.passes).toBe(1);
    expect(run.elapsed).toBeLessThanOrEqual(SEND_WINDOW_STALL_MS + STEP_SLACK);
    expect(run.wire.sends).toHaveLength(run.file.chunks + 1);
  }, 120_000);

  test("a cell never acknowledged in pass 1: two stalls, then the next pass completes", async () => {
    // Every receipt of the chunk is lost until it is sent a third time: its
    // first send and its resend are pass 1's, the third is pass 2's.
    let sendsOfLost = 0;
    const run = await timed("never-acked", storage(), {
      hold: (index) => {
        if (index === LOST) sendsOfLost += 1;
        return false;
      },
      loseReceipt: (index) => index === LOST && sendsOfLost < 3,
    });
    expect(run.outcome.passes).toBe(2);
    // Two stall intervals, then the first confirmation wait.
    expect(run.elapsed).toBeLessThanOrEqual(
      2 * SEND_WINDOW_STALL_MS + RETRANSMIT_TIMEOUT_MS + STEP_SLACK,
    );
    // n + 2 frames: one resend in pass 1, and in pass 2 the chunk again and
    // the cells pass 1 never reached.
    expect(run.wire.sends).toHaveLength(run.file.chunks + 2);
  }, 120_000);

  // Review of item 1, point 5: the resumes as production runs them. The
  // receiver replays its have-set on the new connection (replayHaveSet, as
  // handleOpenChannel does when the transfer's channel opens), racing the
  // sender's first frames; the sender loses what it knew of the receipts only
  // where production does (a reload, or runTransfer's clearTransfer before a
  // resume onto a replacement connection).
  const interrupted = async (name: string) => {
    const clock = installFakeClock();
    restores.push(clock.restore);
    const file = await buildFile(2 * WINDOW_CHUNKS);
    const transferId = transferIdFor(name);
    const io = storage();
    // The connection drops once chunk 64 is on its way: nothing later
    // arrives, and the sender's channel closes under it.
    let dropped = false;
    const first: Awaited<ReturnType<typeof connect>> = await connect(
      file,
      transferId,
      io.dependencies,
      {
        hold: (index) => {
          if (dropped) return true;
          if (index === WINDOW_CHUNKS) {
            dropped = true;
            first.closeSender();
          }
          return false;
        },
      },
    );
    const cut = await drive(
      clock,
      () => first.busy(),
      runPasses(first, outbound(file, transferId), transferId, "all"),
    );
    expect(cut.done).toBe(false);
    // Frames the receiver had not processed are lost with the connection.
    first.close();
    await untilTurns(() => !first.busy());
    const held = (
      (await callWorker("getDBMessageData", [file.rootHex])) as {
        receiveManifest: { count: number };
      }
    ).receiveManifest.count;
    expect(held).toBeGreaterThan(SEND_RECEIPT_WINDOW);
    return { clock, file, transferId, io, held };
  };
  const resume = async (
    run: Awaited<ReturnType<typeof interrupted>>,
    message: InstanceType<typeof OutboundMessage>,
    firstPass: "all" | "resume",
  ) => {
    const wire = await connect(run.file, run.transferId, run.io.dependencies);
    const startedAt = run.clock.now();
    // The receiver replays its have-set, then echoes its capability; the
    // resuming sender waits for that echo (waitForImmediateResumeEcho) before
    // its pass, so the pass starts with every held chunk acknowledged.
    const outcome = await drive(
      run.clock,
      () => wire.busy(),
      wire
        .replay()
        .then(() => runPasses(wire, message, run.transferId, firstPass)),
    );
    expect(outcome.done).toBe(true);
    expect(await heldWhole(run.file)).toBe(true);
    expect(run.io.deferred()).toBe(0);
    // The channel never closed on its queue budget, the receiver never held
    // more than a window of frames undrained, and no stall interval passed.
    expect(wire.overflow()).toBe(0);
    expect(wire.deepest()).toBeLessThanOrEqual(SEND_RECEIPT_WINDOW);
    expect(run.clock.now() - startedAt).toBeLessThan(SEND_WINDOW_STALL_MS);
    // What it sent: exactly the chunks the receiver lacked.
    expect(wire.sends).toHaveLength(run.file.chunks - run.held);
    return { wire, outcome };
  };

  test("a reloaded sender's outbox resume against a receiver that kept its chunks", async () => {
    const run = await interrupted("sender-reload");
    // The page reloads: what it knew of the receipts is gone, and the staged
    // rows are read into a new message on a new connection.
    clearTransfer(ROOM, RECEIVER, run.transferId);
    const { outcome } = await resume(
      run,
      outbound(run.file, run.transferId),
      "all",
    );
    expect(outcome.passes).toBe(1);
  }, 120_000);

  test("a reloaded receiver replays its have-set, and the sender resumes onto the new connection", async () => {
    const run = await interrupted("receiver-reload");
    // The receiver's page reloads: its queue is gone and its worker lets go
    // of the file; what it stored stays. The sender keeps its message, and
    // runTransfer forgets the old connection's receipts before it resumes.
    await callWorker("closeReceiveFile", [run.file.rootHex]);
    clearTransfer(ROOM, RECEIVER, run.transferId);
    await resume(run, outbound(run.file, run.transferId), "resume");
  }, 120_000);

  test("both reload: the outbox resume against a replayed have-set", async () => {
    const run = await interrupted("both-reload");
    await callWorker("closeReceiveFile", [run.file.rootHex]);
    clearTransfer(ROOM, RECEIVER, run.transferId);
    const { outcome } = await resume(
      run,
      outbound(run.file, run.transferId),
      "all",
    );
    expect(outcome.passes).toBe(1);
  }, 120_000);
});

describe("one sender's incomplete receives", () => {
  test("the limit is the number of transfers one connection can carry at once", () => {
    // Every transfer of an immediate room has its own channel, so a sender
    // on one connection can have at most this many open; none of them is
    // refused by the per-sender limit.
    expect(MAX_INCOMPLETE_RECEIVES_PER_SENDER).toBe(
      MAX_MESSAGE_CHANNELS_PER_EDGE,
    );
  });
});
