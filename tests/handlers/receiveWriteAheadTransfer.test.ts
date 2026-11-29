// SEC-SDK-2 end to end at the handler level: the real immediate sender
// (sendChunks for every pass, waitForTransferConfirmation between them, and
// the resume's wait for the replayed receipts, as the transfer loop in
// handleSendMessage.ts runs them) against the real receive queue, receive
// handler and db.worker handler over fake-indexeddb, on real sealed frames.
// What the receiver sends back reaches the sender as handleOpenChannel routes
// it: the capability echo at once, each receipt through the channel's real
// receipt queue to an asynchronous matcher. The receiver stores a chunk only while it ends at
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
  FRAME_TYPE_RECEIPT,
  MAX_INCOMPLETE_RECEIVES_PER_SENDER,
  MAX_RETRANSMITS,
  METADATA_LEN,
  PROOF_LEN,
  RECEIPT_WINDOW_FALLBACK_MS,
  RESUME_ECHO_BASE_WAIT_MS,
  RETRANSMIT_TIMEOUT_MS,
  RECEIVE_WRITE_AHEAD_BYTES,
} from "../../src/utils/constants";
import { classifyFrame } from "../../src/handlers/frameType";
import {
  RECEIPT_REPLAY_BATCH_SIZE,
  RECEIPT_REPLAY_PAUSE_MS,
} from "../../src/handlers/receiptFrame";
import {
  FRAME_TYPE_IMMEDIATE_DISPOSITION,
  IMMEDIATE_RESUME_PROTOCOL,
  acceptImmediateDisposition,
  bindImmediateDisposition,
  sendImmediateResumeCapability,
  waitForImmediateResumeEcho,
} from "../../src/handlers/immediateDisposition";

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
const {
  MAX_QUEUED_FRAMES_PER_CHANNEL,
  createReceiptProcessingQueue,
  enqueue,
  enqueueReceipt,
} = await import("../../src/handlers/handleMessageQueueing");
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
// test may hold the first store at `firstStore` until it opens it, hold every
// store while `holdStores` is pending, and fail the first write of each chunk
// in `failOnce`.
const storage = (
  firstStore?: Promise<void>,
  failOnce?: number | ReadonlySet<number>,
) => {
  const results: ReceiveChunkStoreResult[] = [];
  const stored: number[] = [];
  const failing = new Set(
    typeof failOnce === "number" ? [failOnce] : (failOnce ?? []),
  );
  let gate: Promise<void> | undefined;
  let waiting = 0;
  return {
    results,
    stored,
    deferred: () => results.filter((result) => result.deferred).length,
    /** Hold every store from now until `until` settles. */
    holdStores: (until: Promise<void>) => {
      gate = until;
      void until.then(() => {
        if (gate === until) gate = undefined;
      });
    },
    /** A store waits on `holdStores`: the receiver waits on time, not work. */
    waiting: () => waiting > 0,
    dependencies: {
      beforeRatchetCommit: async () => undefined,
      storeReceiveChunk: async (chunk: ReceiveChunk) => {
        stored.push(chunk.chunkIndex);
        if (stored.length === 1) await firstStore;
        if (gate) {
          waiting += 1;
          await gate;
          waiting -= 1;
        }
        if (failing.delete(chunk.chunkIndex)) {
          // The device fails this one write; the chunk is not stored.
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

// A fresh ratchet pair, receive queue and receipt queue, as a new connection
// has: the old connection's frames in flight are lost with it. When the
// transfer's channel opens, the receiver replays its have-set and echoes how
// many receipts that was, as handleOpenChannel does, racing the sender.
const connect = async (
  file: File,
  transferId: string,
  dependencies: ReturnType<typeof storage>["dependencies"],
  options: {
    hold?: (index: number) => boolean;
    /** True to lose this receipt of a chunk on its way to the sender. */
    loseReceipt?: (index: number) => boolean;
    /**
     * The channel is unordered: a promise delays the receiver's `nth` frame
     * on this connection (from 0) until it settles; undefined delivers it now.
     */
    toSender?: (frame: Uint8Array, nth: number) => Promise<void> | undefined;
    /** Awaited before the sender's receipt handler looks a receipt up. */
    beforeMatch?: () => Promise<void> | undefined;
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
  const label = await compileChannelMessageLabel("chat", file.rootHex);

  const receiving = new AbortController();
  const queue: Uint8Array[] = [];
  const seen = new Set<string>();
  const draining = { value: false };
  const receiptIndex = new Map(file.receipts.map((token, i) => [token, i]));
  const messageListeners = new Set<() => void>();

  // The sender's end of the channel and its receipt queue, bound as
  // handleOpenChannel binds them.
  const receiptQueue = createReceiptProcessingQueue(ROOM, RECEIVER);
  const sends: number[] = [];
  const held: Array<{ index: number; frame: Uint8Array }> = [];
  let sealedIndex = -1;
  let deliverToReceiver = (_frame: Uint8Array): void => undefined;
  const senderChannel = {
    label,
    protocol: IMMEDIATE_RESUME_PROTOCOL,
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
      else deliverToReceiver(frame);
    },
  } as unknown as IRTCDataChannel;
  bindImmediateDisposition(
    senderChannel,
    file.root,
    false,
    () => true,
    receiptQueue,
  );
  // As handleReadReceipt: a worker lookup per receipt, under the edge's
  // processing lock, then the acknowledgement it resolves to.
  let matchWaiting = false;
  const matchReceipt = async (receipt: Uint8Array) => {
    const held = options.beforeMatch?.();
    if (held) {
      matchWaiting = true;
      await held;
      matchWaiting = false;
    }
    await callWorker("getDBMessageData", [file.rootHex]);
    const token = uint8ArrayToHex(receipt);
    const index = receiptIndex.get(token);
    if (index !== undefined) markChunkAcked(ROOM, RECEIVER, transferId, index);
    if (token === file.hashHex)
      markTransferComplete(ROOM, RECEIVER, transferId);
  };
  let receiptOverflow = 0;
  // As handleOpenChannel's onmessage routes a frame on a message channel:
  // the echo is accepted at once, a receipt is queued for the matcher.
  const deliverToSender = (frame: Uint8Array) => {
    if ((senderChannel.readyState as string) !== "open") return;
    const classified = classifyFrame(frame);
    if (classified.type === FRAME_TYPE_RECEIPT) {
      const index = receiptIndex.get(uint8ArrayToHex(classified.payload));
      if (index !== undefined && options.loseReceipt?.(index)) return;
    }
    for (const listener of [...messageListeners]) listener();
    if (classified.type === FRAME_TYPE_IMMEDIATE_DISPOSITION)
      acceptImmediateDisposition(senderChannel, frame);
    else if (
      classified.type === FRAME_TYPE_RECEIPT &&
      !enqueueReceipt(classified.payload, receiptQueue, matchReceipt)
    )
      receiptOverflow += 1;
  };

  // The receiver's end: what it sends goes to the sender, in the order the
  // test's `toSender` lets it.
  let receiverFrames = 0;
  const receiverChannel = {
    label,
    protocol: IMMEDIATE_RESUME_PROTOCOL,
    readyState: "open",
    bufferedAmount: 0,
    send: (data: ArrayBuffer) => {
      const frame = new Uint8Array(data.slice(0));
      const delay = options.toSender?.(frame, receiverFrames++);
      if (delay) void delay.then(() => deliverToSender(frame));
      else deliverToSender(frame);
    },
  } as unknown as IRTCDataChannel;
  bindImmediateDisposition(receiverChannel, file.root, true, () => true);

  let overflow = 0;
  let deepest = 0;
  deliverToReceiver = (frame: Uint8Array) => {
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

  // The receiver's side of the channel opening (handleOpenChannel): the
  // receipt of every chunk it holds, then the echo with their number. While
  // it replays it works, except that after every RECEIPT_REPLAY_BATCH_SIZE
  // receipts it waits RECEIPT_REPLAY_PAUSE_MS on the clock
  // (sendReceiptFramesPaced).
  let opening = true;
  let pausing = false;
  let replayFrames = 0;
  const replayChannel = {
    get readyState() {
      return receiverChannel.readyState;
    },
    get bufferedAmount() {
      return receiverChannel.bufferedAmount;
    },
    send: (data: ArrayBuffer) => {
      replayFrames += 1;
      if (replayFrames % RECEIPT_REPLAY_BATCH_SIZE === 0) {
        pausing = true;
        // Armed before the replay's own pause, so it falls due first.
        setTimeout(() => {
          pausing = false;
        }, RECEIPT_REPLAY_PAUSE_MS);
      }
      receiverChannel.send(data);
    },
  };
  const opened = (async () => {
    const replayed = await replayHaveSet(
      replayChannel,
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
    );
    sendImmediateResumeCapability(receiverChannel, replayed);
    return replayed;
  })().finally(() => {
    opening = false;
    pausing = false;
  });
  return {
    sealer,
    senderChannel,
    sends,
    held,
    /** The receiver's replay and echo, done; how many receipts it replayed. */
    opened,
    overflow: () => overflow,
    receiptOverflow: () => receiptOverflow,
    /** The most frames the receiver held undrained at once. */
    deepest: () => deepest,
    /**
     * Work, not time, is pending: the receiver has frames to process or is
     * processing one, it is replaying and not pausing, or the sender has
     * receipts to match and is not held up.
     */
    busy: () =>
      draining.value ||
      queue.length > 0 ||
      (opening && !pausing) ||
      ((receiptQueue.pending.length > 0 || receiptQueue.draining) &&
        !matchWaiting),
    /** Deliver the frames held back, in the order they were sent. */
    release: () => {
      for (const { frame } of held.splice(0)) deliverToReceiver(frame);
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

// How long a resuming sender waits for the replayed receipts, as
// handleSendMessage's resumeEchoWaitMs computes it.
const resumeWaitMs = (totalChunks: number) =>
  RESUME_ECHO_BASE_WAIT_MS +
  Math.ceil(totalChunks / RECEIPT_REPLAY_BATCH_SIZE) * RECEIPT_REPLAY_PAUSE_MS;

// The sender's loop for one connection, as handleSendMessage's runTransfer
// runs it: a pass, then up to MAX_RETRANSMITS confirmation waits each
// followed by a pass over the reals not acknowledged.
const runPasses = async (
  wire: Awaited<ReturnType<typeof connect>>,
  message: InstanceType<typeof OutboundMessage>,
  transferId: string,
  /**
   * "all": a send's first pass. "outbox": a reloaded sender's outbox resume,
   * which waits for the replayed receipts and then sends a first pass.
   * "resume": onto a replacement connection, where runTransfer waits for the
   * replayed receipts and goes on to its confirmation wait, then sends the
   * reals not acknowledged.
   */
  firstPass: "all" | "outbox" | "resume",
  signal?: AbortSignal,
) => {
  let passes = 0;
  if (firstPass !== "all")
    await waitForImmediateResumeEcho(
      wire.senderChannel,
      resumeWaitMs(message.totalChunks),
      signal,
    );
  if (firstPass !== "resume") {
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

// Moves the fake clock while `pending` runs, and only while nothing but time
// is awaited: no worker call is answered yet and `busy` says no work is
// pending. Time passes only while everything waits on it, to the next timer
// due and at most RECEIPT_WINDOW_FALLBACK_MS at a time.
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
    if (!finished && !busy() && pendingReplies.size === 0) {
      const next = clock.next();
      clock.advance(
        next === undefined
          ? RECEIPT_WINDOW_FALLBACK_MS
          : Math.min(
              RECEIPT_WINDOW_FALLBACK_MS,
              Math.max(0, next - clock.now()),
            ),
      );
    }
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

  // Review of item 1, fix round 2, F2: chunks lost or not stored within one
  // window cost one stall interval together, not one each.
  const timedLosses = async (
    name: string,
    lost: readonly number[],
    how: "transit" | "store",
  ) => {
    const quiet = spyOn(console, "error").mockImplementation(() => undefined);
    restores.push(() => quiet.mockRestore());
    const pending = new Set(lost);
    const run = await timed(
      name,
      storage(undefined, how === "store" ? new Set(lost) : undefined),
      how === "transit"
        ? { hold: (index) => pending.delete(index) }
        : undefined,
    );
    expect(run.outcome.passes).toBe(1);
    expect(run.elapsed).toBeLessThanOrEqual(SEND_WINDOW_STALL_MS + STEP_SLACK);
    // n + k frames: each lost chunk went out again once, all together.
    expect(run.wire.sends).toHaveLength(run.file.chunks + lost.length);
    const resentAt = run.wire.sends.indexOf(lost[0], lost[0] + 1);
    expect(run.wire.sends.slice(resentAt, resentAt + lost.length)).toEqual([
      ...lost,
    ]);
    return run;
  };

  test("five consecutive chunks lost in transit cost one stall together", async () => {
    await timedLosses(
      "lost-five",
      Array.from({ length: 5 }, (_, i) => LOST + i),
      "transit",
    );
  }, 120_000);

  test("five chunks lost in transit across one window cost one stall together", async () => {
    await timedLosses("lost-scattered", [5, 11, 17, 23, 29], "transit");
  }, 120_000);

  test("a restarted receiver that cannot store 31 chunks in a row costs one stall", async () => {
    // A receiver page that reloads mid-transfer refuses every chunk while
    // its new worker waits out the dead page's write lease (task T2E, F1),
    // answering each with a random receipt; then it stores again. 31 chunks
    // of one window are refused, the most one window can hold past its front.
    await timedLosses(
      "restart-31",
      Array.from({ length: SEND_RECEIPT_WINDOW - 1 }, (_, i) => 40 + i),
      "store",
    );
  }, 120_000);

  // Review of item 1, point 5, and of its fix (round 2, F4): the resumes as
  // production runs them. When the transfer's channel opens, the receiver
  // replays its have-set and then echoes how many receipts it replayed
  // (connect's `opened`, as handleOpenChannel does); the resuming sender
  // waits until it has handled that many (waitForImmediateResumeEcho), then
  // runs its pass. The replay, the echo and the pass race; receipts are
  // matched asynchronously through the channel's receipt queue; the channel
  // is unordered. The sender loses what it knew of the receipts only where
  // production does (a reload, or runTransfer's clearTransfer before a resume
  // onto a replacement connection).
  const interrupted = async (
    name: string,
    chunks = 2 * WINDOW_CHUNKS,
    cutAt = WINDOW_CHUNKS,
  ) => {
    const clock = installFakeClock();
    restores.push(clock.restore);
    const file = await buildFile(chunks);
    const transferId = transferIdFor(name);
    const io = storage();
    // The connection drops once chunk `cutAt` is on its way: nothing later
    // arrives, and the sender's channel closes under it.
    let dropped = false;
    const first: Awaited<ReturnType<typeof connect>> = await connect(
      file,
      transferId,
      io.dependencies,
      {
        hold: (index) => {
          if (dropped) return true;
          if (index === cutAt) {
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
      (await callWorker("getDBAllChunkLeafHashes", [
        file.rootHex,
        { roomId: ROOM, fromPeerPublicKey: SENDER_KEY },
      ])) as Array<{ chunkIndex: number }>
    )
      .map(({ chunkIndex }) => chunkIndex)
      .sort((a, b) => a - b);
    expect(held.length).toBeGreaterThan(SEND_RECEIPT_WINDOW);
    const lacking = Array.from({ length: chunks }, (_, i) => i).filter(
      (index) => !held.includes(index),
    );
    return { clock, file, transferId, io, held, lacking };
  };
  type Interrupted = Awaited<ReturnType<typeof interrupted>>;
  interface Resumed {
    wire: Awaited<ReturnType<typeof connect>>;
    outcome: Awaited<ReturnType<typeof runPasses>>;
    elapsed: number;
  }
  // Runs the resume, checks `behaviour` first (what each test is about), then
  // what every resume must end with.
  const resume = async (
    run: Interrupted,
    message: InstanceType<typeof OutboundMessage>,
    firstPass: "outbox" | "resume",
    behaviour: (resumed: Resumed) => void,
    options: Parameters<typeof connect>[3] = {},
  ): Promise<Resumed> => {
    const wire = await connect(
      run.file,
      run.transferId,
      run.io.dependencies,
      options,
    );
    const startedAt = run.clock.now();
    const [replayed, outcome] = await drive(
      run.clock,
      () => wire.busy() && !run.io.waiting(),
      Promise.all([
        wire.opened,
        runPasses(wire, message, run.transferId, firstPass),
      ]),
    );
    const resumed = { wire, outcome, elapsed: run.clock.now() - startedAt };
    behaviour(resumed);
    // Neither queue closed on its budget.
    expect(wire.overflow()).toBe(0);
    expect(wire.receiptOverflow()).toBe(0);
    expect(outcome.done).toBe(true);
    expect(await heldWhole(run.file)).toBe(true);
    expect(run.io.deferred()).toBe(0);
    // The echo counted every receipt the replay sent.
    expect(replayed).toBe(run.held.length);
    return resumed;
  };
  // A resume that started once every replayed receipt was handled: the
  // receiver never held more than a window of frames undrained, no stall
  // interval passed, and it sent exactly the chunks the receiver lacked.
  const exactly = (run: Interrupted) => (resumed: Resumed) => {
    expect(resumed.wire.deepest()).toBeLessThanOrEqual(SEND_RECEIPT_WINDOW);
    expect(resumed.elapsed).toBeLessThan(SEND_WINDOW_STALL_MS);
    expect(resumed.wire.sends).toEqual(run.lacking);
  };
  const forget = async (run: Interrupted, receiverReloads: boolean) => {
    // A receiver page that reloads loses its queue and its worker lets go of
    // the file; what it stored stays. A sender page that reloads loses what
    // it knew of the receipts; a sender resuming onto a replacement
    // connection forgets them in runTransfer.
    if (receiverReloads)
      await callWorker("closeReceiveFile", [run.file.rootHex]);
    clearTransfer(ROOM, RECEIVER, run.transferId);
  };
  const sleep = (ms: number) =>
    new Promise<void>((resolve) => setTimeout(resolve, ms));

  test("a reloaded sender's outbox resume against a receiver that kept its chunks", async () => {
    const run = await interrupted("sender-reload");
    await forget(run, false);
    const resumed = await resume(
      run,
      outbound(run.file, run.transferId),
      "outbox",
      exactly(run),
    );
    expect(resumed.outcome.passes).toBe(1);
  }, 120_000);

  test("a reloaded receiver replays its have-set, and the sender resumes onto the new connection", async () => {
    const run = await interrupted("receiver-reload");
    await forget(run, true);
    await resume(
      run,
      outbound(run.file, run.transferId),
      "resume",
      exactly(run),
    );
  }, 120_000);

  test("both reload: the outbox resume against a replayed have-set", async () => {
    const run = await interrupted("both-reload");
    await forget(run, true);
    const resumed = await resume(
      run,
      outbound(run.file, run.transferId),
      "outbox",
      exactly(run),
    );
    expect(resumed.outcome.passes).toBe(1);
  }, 120_000);

  test("the echo overtakes the last eight replayed receipts on the wire", async () => {
    const run = await interrupted("echo-first");
    await forget(run, false);
    // The channel is unordered: the replay's last eight receipts arrive a
    // second after the echo that follows them.
    const late = run.held.length - 8;
    await resume(
      run,
      outbound(run.file, run.transferId),
      "outbox",
      exactly(run),
      {
        toSender: (frame, nth) =>
          frame[0] === FRAME_TYPE_RECEIPT &&
          nth >= late &&
          nth < run.held.length
            ? sleep(1_000)
            : undefined,
      },
    );
  }, 120_000);

  test("the sender handles the replayed receipts only after the echo is in", async () => {
    const run = await interrupted("slow-match");
    await forget(run, true);
    // Both pages reloaded. The sender's receipt handler is held up for a
    // second (a busy worker): every replayed receipt is still queued when the
    // echo is accepted. (A resume onto a replacement connection waits for a
    // confirmation interval before its pass, which hides this.)
    const until = run.clock.now() + 1_000;
    await resume(
      run,
      outbound(run.file, run.transferId),
      "outbox",
      exactly(run),
      {
        beforeMatch: () => {
          const left = until - run.clock.now();
          return left > 0 ? sleep(left) : undefined;
        },
      },
    );
  }, 120_000);

  // The guarantee: during a resume the receiver never holds more than
  // MAX_QUEUED_FRAMES_PER_CHANNEL frames it has not drained, whatever order
  // the replay, the echo and the sender's cells arrive in. Each case holds
  // the receiver's stores for a while (a slow device), so what the sender
  // sends stays queued, and lets the replayed receipts in a piece at a time:
  // each piece moves the sender's first unacknowledged chunk without the
  // receiver draining anything.
  const PIECES = 4;
  const piecewise = async (
    name: string,
    order: "echo-first" | "after-the-bound",
    behaviour: (run: Interrupted, resumed: Resumed) => void = () => undefined,
  ) => {
    const run = await interrupted(name, THREE_WINDOWS, 160);
    await forget(run, false);
    const message = outbound(run.file, run.transferId);
    const replayed = run.held.length;
    const perPiece = Math.ceil(replayed / PIECES);
    // When each piece of the replay, and the echo, reach the sender. Echo
    // first, the pieces come 200 ms apart and all within the sender's bound;
    // after the bound, a second apart.
    const bound = resumeWaitMs(message.totalChunks);
    let echoDelivered: (() => void) | undefined;
    const echoed = new Promise<void>((resolve) => {
      echoDelivered = resolve;
    });
    const pieceAt = (piece: number): Promise<void> =>
      order === "echo-first"
        ? echoed.then(() => sleep((piece + 1) * 200))
        : sleep(bound + (piece + 1) * 1_000);
    const pieces = Array.from({ length: PIECES }, (_, piece) => pieceAt(piece));
    // The stores open a second after the last piece.
    run.io.holdStores(
      order === "echo-first"
        ? echoed.then(() => sleep(PIECES * 200 + 1_000))
        : sleep(bound + (PIECES + 1) * 1_000),
    );
    await resume(
      run,
      message,
      "outbox",
      (resumed) => {
        expect(resumed.wire.overflow()).toBe(0);
        expect(resumed.wire.deepest()).toBeLessThanOrEqual(
          MAX_QUEUED_FRAMES_PER_CHANNEL,
        );
        // The sender's two windows: at most one window of cells undrained
        // before a stall's resends, which add at most one window.
        expect(resumed.wire.deepest()).toBeLessThan(2 * SEND_RECEIPT_WINDOW);
        behaviour(run, resumed);
      },
      {
        toSender: (frame, nth) => {
          if (frame[0] === FRAME_TYPE_IMMEDIATE_DISPOSITION) {
            if (order === "echo-first") {
              echoDelivered?.();
              return undefined;
            }
            return pieces[PIECES - 1];
          }
          return nth < replayed
            ? pieces[Math.floor(nth / perPiece)]
            : undefined;
        },
      },
    );
  };

  test("the echo first, then the replay a piece at a time: never more than the queue holds", async () => {
    await piecewise("piecewise-echo-first", "echo-first", (run, resumed) => {
      // The pass waited for every piece, so it sent only what was lacking.
      expect(resumed.wire.sends).toEqual(run.lacking);
    });
  }, 120_000);

  test("the replay arrives only after the sender's bound, a piece at a time: never more than the queue holds", async () => {
    await piecewise("piecewise-late", "after-the-bound");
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
