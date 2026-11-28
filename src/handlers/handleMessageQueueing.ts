import {
  handleReceiveMessage,
  reportReceiveStorageError,
  settleHeldFile,
  verifyHeldFile,
  type ReceiveMessageDependencies,
  type ReceiveMessageResult,
} from "./handleReceiveMessage";
import { getRatchetGate, isCurrentRatchetGateLease } from "./ratchetGate";
import { sendReceiptFrame } from "./receiptFrame";
import {
  queueScheduledReceipt,
  queueScheduledChunkReceipt,
} from "./coverTransfer";

import {
  closeReceiveFile,
  onHeldFileSettled,
  onVerificationProgress,
} from "../db/api";

import { uint8ArrayToHex } from "../utils/uint8array";
import { RECEIVE_VERIFY_RECEIPT_INTERVAL_MS } from "../utils/constants";

import {
  resetMessageReceiveProgress,
  setMessage,
  setMessageAllChunks,
  incrementMessageStats,
} from "../reducers/roomSlice";

import { crypto_hash_sha512_BYTES } from "../cryptography/interfaces";

import type { LibCrypto } from "../cryptography/libcrypto";
import type { BaseQueryApi } from "@reduxjs/toolkit/query";
import type { UnknownAction } from "@reduxjs/toolkit";
import type { RatchetGateLease } from "./ratchetGate";
import type { HeldFileSettledNotice } from "../db/types";
import type {
  IRTCDataChannel,
  IRTCPeerConnection,
} from "../api/webrtc/interfaces";

const k32 = (u8: Uint8Array) => {
  if (u8.byteLength < 32) {
    return `${String(u8.byteLength)}:${uint8ArrayToHex(u8)}`;
  }

  const head = new DataView(u8.buffer, u8.byteOffset, 16);
  const tail = new DataView(u8.buffer, u8.byteOffset + u8.byteLength - 16, 16);

  const h1 = head.getBigUint64(0, false).toString(16).padStart(16, "0");
  const h2 = head.getBigUint64(8, false).toString(16).padStart(16, "0");
  const t1 = tail.getBigUint64(0, false).toString(16).padStart(16, "0");
  const t2 = tail.getBigUint64(8, false).toString(16).padStart(16, "0");

  return h1 + h2 + t1 + t2;
};

const processingLocks = new Map<string, Promise<void>>();
const queuedBytesByEdge = new Map<string, number>();

/**
 * True while this room/peer edge still has queued inbound chunk frames or an
 * in-flight frame handler. The sparse-PQ orchestrator drains to quiescence
 * before an epoch transition so old-epoch first-chunks are not orphaned.
 */
export const hasQueuedEdgeReceiveWork = (
  roomId: string,
  peerId: string,
): boolean => {
  const key = edgeQueueKey(roomId, peerId);
  return (queuedBytesByEdge.get(key) ?? 0) > 0 || processingLocks.has(key);
};

export const waitForEdgeReceiveQuiescence = async (
  roomId: string,
  peerId: string,
): Promise<void> => {
  const key = edgeQueueKey(roomId, peerId);
  for (;;) {
    const inFlight = processingLocks.get(key);
    if (!inFlight && (queuedBytesByEdge.get(key) ?? 0) === 0) return;
    if (inFlight) await inFlight.catch(() => undefined);
    else await new Promise((resolve) => setTimeout(resolve, 10));
  }
};
const queuedBytesByChannel = new WeakMap<Uint8Array[], number>();
const queuedReceiptsByEdge = new Map<string, number>();

/**
 * A terminal receipt may ride an immediate frame only in immediate mode. In a
 * scheduled-cover room acknowledgement substitutes into a reverse cover slot,
 * so an immediate frame here would be an unscheduled emission correlated with
 * message completion.
 */
export const shouldSendImmediateTerminalReceipt = (
  epc?: Pick<IRTCPeerConnection, "coverRuntime">,
): boolean => epc?.coverRuntime === undefined;

export const MAX_QUEUED_FRAMES_PER_CHANNEL = 64;
export const MAX_QUEUED_BYTES_PER_EDGE = 16 * 1024 * 1024;
export const MAX_QUEUED_RECEIPTS_PER_CHANNEL = 2_048;
export const MAX_QUEUED_RECEIPTS_PER_EDGE = 8_192;

const edgeQueueKey = (roomId: string, peerId: string): string =>
  `${String(roomId.length)}:${roomId}${peerId}`;

export interface MessageProcessingState {
  value: boolean;
  released?: boolean;
  idleWaiters?: Set<() => void>;
}

const settleMessageQueueIdle = (
  queue: Uint8Array[],
  state: MessageProcessingState,
): void => {
  if (state.value || queue.length > 0) return;
  const waiters = state.idleWaiters;
  state.idleWaiters = undefined;
  if (waiters) for (const resolve of waiters) resolve();
};

export const waitForQueuedMessageFrames = (
  queue: Uint8Array[],
  state: MessageProcessingState,
): Promise<void> => {
  if (!state.value && queue.length === 0) return Promise.resolve();
  return new Promise<void>((resolve) => {
    state.idleWaiters ??= new Set();
    state.idleWaiters.add(resolve);
  });
};

const adjustQueuedBytes = (
  queue: Uint8Array[],
  roomId: string,
  peerId: string,
  delta: number,
): void => {
  const nextChannel = Math.max(
    0,
    (queuedBytesByChannel.get(queue) ?? 0) + delta,
  );
  if (nextChannel === 0) queuedBytesByChannel.delete(queue);
  else queuedBytesByChannel.set(queue, nextChannel);

  const key = edgeQueueKey(roomId, peerId);
  const nextEdge = Math.max(0, (queuedBytesByEdge.get(key) ?? 0) + delta);
  if (nextEdge === 0) queuedBytesByEdge.delete(key);
  else queuedBytesByEdge.set(key, nextEdge);
};

export const releaseQueuedMessageFrames = (
  queue: Uint8Array[],
  roomId: string,
  peerId: string,
  state?: MessageProcessingState,
): void => {
  if (state) state.released = true;
  const bytes = queue.reduce((total, frame) => total + frame.byteLength, 0);
  queue.length = 0;
  if (bytes > 0) adjustQueuedBytes(queue, roomId, peerId, -bytes);
  if (state) settleMessageQueueIdle(queue, state);
};

const withProcessingLock = async <T>(
  key: string,
  fn: () => Promise<T>,
): Promise<T> => {
  const prev = processingLocks.get(key) ?? Promise.resolve();

  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });

  const tail = prev.then(() => gate);
  processingLocks.set(key, tail);

  await prev;

  try {
    return await fn();
  } finally {
    release();

    if (processingLocks.get(key) === tail) {
      processingLocks.delete(key);
    }
  }
};

export interface ReceiptProcessingQueue {
  readonly roomId: string;
  readonly peerId: string;
  readonly pending: Uint8Array[];
  readonly seen: Set<string>;
  draining: boolean;
  released: boolean;
  /**
   * Receipts this queue has taken (enqueueReceipt answered true), including
   * one dropped as a duplicate of a receipt still queued or in flight.
   */
  received: number;
  /**
   * Of those, the ones handled. A duplicate counts when it is taken, while
   * its twin is not yet handled, so `settled === received` exactly when every
   * receipt taken has been handled.
   */
  settled: number;
  /** Called each time `received` or `settled` grows. */
  onProgress?: () => void;
}

export const createReceiptProcessingQueue = (
  roomId: string,
  peerId: string,
): ReceiptProcessingQueue => ({
  roomId,
  peerId,
  pending: [],
  seen: new Set<string>(),
  draining: false,
  released: false,
  received: 0,
  settled: 0,
});

const adjustQueuedReceipts = (
  state: ReceiptProcessingQueue,
  delta: number,
): void => {
  const key = edgeQueueKey(state.roomId, state.peerId);
  const next = Math.max(0, (queuedReceiptsByEdge.get(key) ?? 0) + delta);
  if (next === 0) queuedReceiptsByEdge.delete(key);
  else queuedReceiptsByEdge.set(key, next);
};

export const releaseQueuedReceipts = (state: ReceiptProcessingQueue): void => {
  if (state.released) return;
  state.released = true;
  const count = state.pending.length;
  state.pending.length = 0;
  state.seen.clear();
  if (count > 0) adjustQueuedReceipts(state, -count);
};

const drainReceipts = async (
  state: ReceiptProcessingQueue,
  processReceipt: (receipt: Uint8Array) => Promise<void>,
): Promise<void> => {
  if (state.draining || state.released) return;
  state.draining = true;
  const lockKey = edgeQueueKey(state.roomId, state.peerId);
  try {
    for (;;) {
      if (state.released) break;
      const receipt = state.pending.shift();
      if (!receipt) break;
      adjustQueuedReceipts(state, -1);
      try {
        await withProcessingLock(lockKey, () => processReceipt(receipt));
      } finally {
        // Deduplicate only while queued/in flight. A later retransmit must be
        // allowed to retry after a transient worker/storage failure.
        state.seen.delete(k32(receipt));
        state.settled += 1;
        state.onProgress?.();
      }
    }
  } catch (error) {
    // One malformed/unresolvable authenticated receipt must not strand every
    // later acknowledgement behind a permanently rejected drain promise.
    console.error(error);
  } finally {
    state.draining = false;
    if (!state.released && state.pending.length > 0)
      void drainReceipts(state, processReceipt);
  }
};

/**
 * Queue one already-classified 64-byte receipt token. This is deliberately a
 * bounded data queue, not one promise per onmessage event. At most one handler
 * executes per room/peer edge, even when many message channels are open.
 */
export const enqueueReceipt = (
  receipt: Uint8Array,
  state: ReceiptProcessingQueue,
  processReceipt: (receipt: Uint8Array) => Promise<void>,
): boolean => {
  if (state.released) return false;

  const fingerprint = k32(receipt);
  if (state.seen.has(fingerprint)) {
    state.received += 1;
    state.settled += 1;
    state.onProgress?.();
    return true;
  }

  const edgeCount =
    queuedReceiptsByEdge.get(edgeQueueKey(state.roomId, state.peerId)) ?? 0;
  if (
    state.pending.length >= MAX_QUEUED_RECEIPTS_PER_CHANNEL ||
    edgeCount >= MAX_QUEUED_RECEIPTS_PER_EDGE
  )
    return false;

  state.seen.add(fingerprint);
  // Keep flood-dedup memory finite. Receipt semantics remain independently
  // idempotent in reconcile.ts when an old token is observed again.
  if (state.seen.size > MAX_QUEUED_RECEIPTS_PER_CHANNEL * 2) state.seen.clear();

  state.pending.push(receipt);
  state.received += 1;
  adjustQueuedReceipts(state, 1);
  state.onProgress?.();
  if (!state.draining) void drainReceipts(state, processReceipt);
  return true;
};

type PerFrameReceiptResult = Pick<
  ReceiveMessageResult,
  "chunkHash" | "chunkIndex" | "chunkSize" | "totalSize"
>;

/**
 * Emit exactly one receipt-shaped frame for every inbound chunk frame. Real
 * cells use their rooted token; cover/dropped cells use an unlinkable random
 * token so an observer cannot infer which slot carried bytes.
 */
export const sendReceiveFrameReceipt = (
  result: PerFrameReceiptResult,
  channel: IRTCDataChannel | undefined,
): boolean => {
  if (
    result.totalSize > 0 &&
    result.chunkHash.length === crypto_hash_sha512_BYTES &&
    result.chunkIndex > -1 &&
    result.chunkSize > 0
  )
    return channel ? sendReceiptFrame(channel, result.chunkHash) : false;

  if (channel?.readyState !== "open") return false;
  const decoyReceipt = new Uint8Array(crypto_hash_sha512_BYTES);
  crypto.getRandomValues(decoyReceipt);
  return sendReceiptFrame(channel, decoyReceipt);
};

/** What completing (or resetting) one received message needs to know. */
interface ReceivedMessage {
  date: Date;
  fromPeerPublicKey?: string;
  totalSize: number;
  messageType: number;
  filename: string;
  messageHash: Uint8Array;
}

// Mark a received message complete for the app and send its terminal
// receipt. Scheduled mode substitutes the terminal receipt into a reverse
// cover slot, never an immediate frame.
const completeReceivedMessage = async (
  message: ReceivedMessage,
  api: BaseQueryApi,
  roomId: string,
  peerId: string,
  channelLabel: string,
  merkleRootHex: string,
  merkleRoot: Uint8Array,
  extChannel: IRTCDataChannel | undefined,
  epc: IRTCPeerConnection | undefined,
  dependencies: ReceiveMessageDependencies,
): Promise<void> => {
  // Scheduled mode: confirm the whole message with ONE terminal receipt
  // cover cell (token == transfer root) so the sender's send resolves.
  if (epc?.coverRuntime) queueScheduledReceipt(epc, merkleRoot, merkleRoot);

  // Flush + close the OPFS write handle before flipping the UI to 100% so
  // readMessage can open the finished file without hitting the write lock.
  // No-op for text (no handle) and for a re-observed completion.
  await (dependencies.closeReceiveFile ?? closeReceiveFile)(merkleRootHex);

  api.dispatch(
    setMessageAllChunks({
      roomId,
      merkleRootHex,
      sha512Hex: uint8ArrayToHex(message.messageHash),
      fromPeerId: peerId,
      fromPeerPublicKey: message.fromPeerPublicKey,
      totalSize: message.totalSize,
      messageType: message.messageType,
      filename: message.filename,
      channelLabel,
      timestamp: message.date.getTime(),
      alsoSendFinishedMessage: true,
    }),
  );

  // Scheduled mode already queued the terminal receipt as a cover cell
  // above; emitting this immediate 65-byte frame as well would put an
  // off-schedule, distinctively sized packet on the wire at the exact
  // instant a real transfer completed — correlated with the event the
  // cover schedule exists to hide. (It was also inert: the sender never
  // attaches a message handler to the cover lane it arrives on.)
  if (shouldSendImmediateTerminalReceipt(epc) && extChannel)
    sendReceiptFrame(extChannel, message.messageHash);
};

/** A received file whose last chunk is held while the file is verified. */
interface HeldFile extends ReceivedMessage {
  token: string;
  chunkIndex: number;
  chunkSize: number;
  /** The held chunk's ordinary (rooted) receipt token. */
  receipt: Uint8Array;
  lease: RatchetGateLease | undefined;
}

// Re-send a held file's ordinary receipt (every chunk acknowledged, not
// complete) through the same function and path that sent it: an immediate
// receipt frame on the message channel, or a scheduled chunk receipt that rides
// the next reverse cover slot, so the cover cadence does not change.
const resendHeldReceipt = (
  held: HeldFile,
  merkleRoot: Uint8Array,
  extChannel: IRTCDataChannel | undefined,
  epc: IRTCPeerConnection | undefined,
): void => {
  if (epc?.coverRuntime)
    queueScheduledChunkReceipt(epc, merkleRoot, held.receipt);
  else
    sendReceiveFrameReceipt(
      {
        chunkHash: held.receipt,
        chunkIndex: held.chunkIndex,
        chunkSize: held.chunkSize,
        totalSize: held.totalSize,
      },
      extChannel,
    );
};

// Verify a held file outside the edge's receive lock, then take the lock
// again only to commit the outcome. Other frames on the edge (chat, receipts,
// healing) are handled while the file is hashed. The verdict is committed
// only if the edge that delivered the file is still current: after a
// teardown or room leave nothing completes, and the next copy of the held
// chunk verifies the file again.
const finishHeldFile = async (
  held: HeldFile,
  api: BaseQueryApi,
  roomId: string,
  peerId: string,
  channelLabel: string,
  merkleRootHex: string,
  merkleRoot: Uint8Array,
  extChannel: IRTCDataChannel | undefined,
  epc: IRTCPeerConnection | undefined,
  signal: AbortSignal | undefined,
  dependencies: ReceiveMessageDependencies,
): Promise<void> => {
  const { lease } = held;
  const edgeIsCurrent = (): boolean =>
    lease !== undefined && isCurrentRatchetGateLease(roomId, peerId, lease);
  // While the worker reports progress on this attempt, tell the sender the
  // file is still being verified: at most once per
  // RECEIVE_VERIFY_RECEIPT_INTERVAL_MS, and only when the hash advanced since
  // the last receipt, so the wire carries neither the hash rate nor a stuck
  // run. Silence once it ends, stalls, or this edge closes. The held chunk's
  // own receipt has just gone out.
  let reporting = true;
  let lastReceiptAt = Date.now();
  let lastReceiptBytes = 0;
  const unsubscribe = (
    dependencies.onVerificationProgress ?? onVerificationProgress
  )((progress) => {
    if (
      !reporting ||
      progress.merkleRoot !== merkleRootHex ||
      progress.token !== held.token
    )
      return;
    if (signal?.aborted || !edgeIsCurrent()) {
      stopReporting();
      return;
    }
    const now = Date.now();
    if (
      progress.hashedBytes <= lastReceiptBytes ||
      now - lastReceiptAt < RECEIVE_VERIFY_RECEIPT_INTERVAL_MS
    )
      return;
    lastReceiptAt = now;
    lastReceiptBytes = progress.hashedBytes;
    resendHeldReceipt(held, merkleRoot, extChannel, epc);
  });
  const stopReporting = (): void => {
    reporting = false;
    unsubscribe();
    signal?.removeEventListener("abort", stopReporting);
  };
  signal?.addEventListener("abort", stopReporting, { once: true });
  // This edge's name on the attempt: a reconnect's edge holds it under its own.
  const holder = crypto.randomUUID();
  let verdict: Awaited<ReturnType<typeof verifyHeldFile>>;
  try {
    verdict = await verifyHeldFile(
      merkleRootHex,
      held.token,
      holder,
      signal,
      edgeIsCurrent,
      dependencies,
    );
  } finally {
    stopReporting();
  }
  await withProcessingLock(edgeQueueKey(roomId, peerId), async () => {
    const outcome = await settleHeldFile(
      {
        roomId,
        fromPeerId: peerId,
        merkleRoot: merkleRootHex,
        filename: held.filename,
        totalSize: held.totalSize,
        chunkIndex: held.chunkIndex,
      },
      held.token,
      holder,
      verdict,
      edgeIsCurrent(),
      dependencies,
    );
    if (outcome === "complete")
      await completeReceivedMessage(
        held,
        api,
        roomId,
        peerId,
        channelLabel,
        merkleRootHex,
        merkleRoot,
        extChannel,
        epc,
        dependencies,
      );
    else if (outcome === "integrity")
      // The worker dropped the file's chunks; show that at once rather than
      // the pre-failure progress until a reload.
      api.dispatch(resetMessageReceiveProgress({ roomId, merkleRootHex }));
  });
};

/**
 * Show the outcome of a held file the worker verified on its own at the next
 * start: the same events and progress as a live verification. No terminal
 * receipt is sent from here; the sender's next copy of the last chunk is
 * answered from the recorded outcome. The store is reached through a lazy
 * import (as in inboundTransferSweep.ts): this module loads before it.
 */
export const applyHeldFileSettled = async (
  notice: HeldFileSettledNotice,
  dispatch?: (action: UnknownAction) => unknown,
): Promise<void> => {
  const context = {
    roomId: notice.roomId,
    fromPeerId: notice.fromPeerId,
    merkleRoot: notice.merkleRoot,
    filename: notice.filename,
    totalSize: notice.totalSize,
    chunkIndex: notice.chunkIndex,
  };
  if (notice.outcome === "aborted") {
    if (notice.verdict === "storage-failed")
      reportReceiveStorageError(context, { failure: "storage-failed" });
    return;
  }
  const send: (action: UnknownAction) => unknown =
    dispatch ??
    ((await import("../store")).dispatch as (action: UnknownAction) => unknown);
  if (notice.outcome === "integrity") {
    reportReceiveStorageError(context, { failure: "integrity" });
    send(
      resetMessageReceiveProgress({
        roomId: notice.roomId,
        merkleRootHex: notice.merkleRoot,
      }),
    );
    return;
  }
  send(
    setMessageAllChunks({
      roomId: notice.roomId,
      merkleRootHex: notice.merkleRoot,
      sha512Hex: notice.hash,
      fromPeerId: notice.fromPeerId,
      fromPeerPublicKey: notice.fromPeerPublicKey,
      totalSize: notice.totalSize,
      messageType: notice.messageType,
      filename: notice.filename,
      channelLabel: notice.channelLabel,
      timestamp: notice.timestamp,
      alsoSendFinishedMessage: true,
    }),
  );
};

onHeldFileSettled((notice) => {
  void applyHeldFileSettled(notice).catch((error: unknown) => {
    console.error("p2party: could not apply a held file's outcome", error);
  });
});

const processMessage = async (
  data: Uint8Array,
  api: BaseQueryApi,
  roomId: string,
  peerId: string,
  channelLabel: string,
  merkleRootHex: string,
  merkleRoot: Uint8Array,
  extChannel: IRTCDataChannel | undefined,
  epc: IRTCPeerConnection | undefined,
  receiveMessageModule: LibCrypto,
  signal?: AbortSignal,
  dependencies: ReceiveMessageDependencies = {},
): Promise<{ receivedFullSize: boolean; held?: HeldFile }> => {
  if (signal?.aborted) return { receivedFullSize: false };
  if (epc) {
    try {
      const transportGateLease = epc.ratchetGateLease;
      if (!isCurrentRatchetGateLease(roomId, peerId, transportGateLease))
        return { receivedFullSize: false };
      // Do not decrypt until the PACE + Double-Ratchet handshake has seeded the
      // per-peer ratchet (the `main` channel opens this gate). A chunk that
      // races ahead of the handshake waits here rather than being dropped; a
      // failed handshake rejects the gate, caught below.
      await getRatchetGate(roomId, peerId);
      if (signal?.aborted) return { receivedFullSize: false };
      if (!isCurrentRatchetGateLease(roomId, peerId, transportGateLease))
        return { receivedFullSize: false };

      const receiveResult = await handleReceiveMessage(
        data,
        roomId,
        channelLabel,
        epc,
        merkleRoot,
        receiveMessageModule,
        signal,
        dependencies,
      );
      const {
        date,
        chunkSize,
        chunkIndex,
        receivedFullSize,
        chunkAlreadyExists,
        totalSize,
        messageType,
        filename,
        messageHash,
      } = receiveResult;

      if (signal?.aborted) return { receivedFullSize: false };

      // Immediate mode acks each frame with a 65-byte receipt on its channel.
      // Scheduled mode never uses immediate receipts: acknowledgement rides a
      // cover slot instead: bounded chunk-token batches plus terminal completion.
      if (!epc?.coverRuntime)
        sendReceiveFrameReceipt(receiveResult, extChannel);
      else if (
        receiveResult.chunkHash.length === crypto_hash_sha512_BYTES &&
        chunkIndex >= 0 &&
        chunkSize > 0 &&
        totalSize > 0
      )
        queueScheduledChunkReceipt(epc, merkleRoot, receiveResult.chunkHash);

      const hashHex = uint8ArrayToHex(messageHash);
      const message: ReceivedMessage = {
        date,
        fromPeerPublicKey: receiveResult.fromPeerPublicKey,
        totalSize,
        messageType,
        filename,
        messageHash,
      };

      if (receivedFullSize)
        await completeReceivedMessage(
          message,
          api,
          roomId,
          peerId,
          channelLabel,
          merkleRootHex,
          merkleRoot,
          extChannel,
          epc,
          dependencies,
        );
      else if (chunkSize > 0 && chunkIndex > -1 && !chunkAlreadyExists) {
        api.dispatch(
          setMessage({
            roomId,
            merkleRootHex,
            sha512Hex: hashHex,
            fromPeerId: peerId,
            fromPeerPublicKey: receiveResult.fromPeerPublicKey,
            // A held last chunk counts only once its file verifies; reaching
            // the total here would also close the message channel.
            chunkSize: receiveResult.verification === undefined ? chunkSize : 0,
            totalSize,
            messageType,
            filename,
            channelLabel,
            timestamp: date.getTime(),
          }),
        );
      }

      // Telemetry: count every frame received (incl. decoys), flag the reals —
      // lets the UI show total ≫ real (the obfuscation working). Dispatched
      // AFTER the message is created above so the increment lands. Progress %
      // stays over the real message (savedSize / totalSize), unchanged.
      api.dispatch(
        incrementMessageStats({
          roomId,
          merkleRootHex,
          real: chunkSize > 0 && chunkIndex > -1 && !chunkAlreadyExists,
        }),
      );

      return receiveResult.verification === undefined
        ? { receivedFullSize }
        : {
            receivedFullSize,
            held: {
              ...message,
              token: receiveResult.verification,
              chunkIndex,
              chunkSize,
              receipt: Uint8Array.from(receiveResult.chunkHash),
              lease: transportGateLease,
            },
          };
    } catch (error) {
      console.error(error);

      return { receivedFullSize: false };
    }
  }

  return { receivedFullSize: false };
};

const drain = async (
  queue: Uint8Array[],
  seen: Set<string>,
  drainingRef: MessageProcessingState,
  api: BaseQueryApi,
  roomId: string,
  peerId: string,
  channelLabel: string,
  merkleRootHex: string,
  merkleRoot: Uint8Array,
  extChannel: IRTCDataChannel | undefined,
  epc: IRTCPeerConnection | undefined,
  receiveMessageModule: LibCrypto,
  signal?: AbortSignal,
  dependencies: ReceiveMessageDependencies = {},
) => {
  if (drainingRef.value || drainingRef.released || signal?.aborted) return;
  drainingRef.value = true;
  const lockKey = edgeQueueKey(roomId, peerId);
  try {
    for (;;) {
      if (drainingRef.released || signal?.aborted) break;
      // Oldest first. Frames are stored in the order they came, so chunks a
      // sender sent in file order reach storage in file order and the
      // contiguous prefix moves with them (RECEIVE_WRITE_AHEAD_BYTES). Taking
      // the newest first let a backlog's oldest frame wait under newer ones
      // while the prefix stood still.
      const chunk = queue.shift();
      if (!chunk) break;
      adjustQueuedBytes(queue, roomId, peerId, -chunk.byteLength);

      const { held } = await withProcessingLock(lockKey, async () =>
        processMessage(
          chunk,
          api,
          roomId,
          peerId,
          channelLabel,
          merkleRootHex,
          merkleRoot,
          extChannel,
          epc,
          receiveMessageModule,
          signal,
          dependencies,
        ),
      );
      // The file is verified after this frame's lock is released; the drain
      // goes on with the next frame meanwhile.
      if (held)
        void finishHeldFile(
          held,
          api,
          roomId,
          peerId,
          channelLabel,
          merkleRootHex,
          merkleRoot,
          extChannel,
          epc,
          signal,
          dependencies,
        ).catch((error: unknown) => {
          console.error("p2party: received file verification failed", error);
        });

      // if (receivedFullSize) {
      //   queue = [];
      //   seen = new Set<string>();
      //
      //   break;
      // }
    }
  } finally {
    drainingRef.value = false;
    if (queue.length > 0 && !drainingRef.released && !signal?.aborted)
      void drain(
        queue,
        seen,
        drainingRef,
        api,
        roomId,
        peerId,
        channelLabel,
        merkleRootHex,
        merkleRoot,
        extChannel,
        epc,
        receiveMessageModule,
        signal,
        dependencies,
      );
    else settleMessageQueueIdle(queue, drainingRef);
  }
};

export const enqueue = (
  data: Uint8Array,
  queue: Uint8Array[],
  seen: Set<string>,
  drainingRef: MessageProcessingState,
  api: BaseQueryApi,
  roomId: string,
  peerId: string,
  channelLabel: string,
  merkleRootHex: string,
  merkleRoot: Uint8Array,
  extChannel: IRTCDataChannel | undefined,
  epc: IRTCPeerConnection | undefined,
  receiveMessageModule: LibCrypto,
  signal?: AbortSignal,
  /** Test/fault-injection seam for storage; production uses the worker. */
  dependencies: ReceiveMessageDependencies = {},
): boolean => {
  if (drainingRef.released || signal?.aborted) return false;
  const k = k32(data);
  if (seen.has(k)) return true; // drop duplicate-in-queue

  const edgeBytes = queuedBytesByEdge.get(edgeQueueKey(roomId, peerId)) ?? 0;
  if (
    queue.length >= MAX_QUEUED_FRAMES_PER_CHANNEL ||
    edgeBytes + data.byteLength > MAX_QUEUED_BYTES_PER_EDGE
  )
    return false;

  seen.add(k);

  // Dedup state is disposable. Keep it bounded well below an OOM-sized history.
  const MAX_SEEN_SIZE = 4096;
  if (seen.size > MAX_SEEN_SIZE) seen.clear();

  queue.push(data);
  adjustQueuedBytes(queue, roomId, peerId, data.byteLength);

  if (!drainingRef.value)
    void drain(
      queue,
      seen,
      drainingRef,
      api,
      roomId,
      peerId,
      channelLabel,
      merkleRootHex,
      merkleRoot,
      extChannel,
      epc,
      receiveMessageModule,
      signal,
      dependencies,
    );

  return true;
};
