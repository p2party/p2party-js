import { afterEach, beforeAll, describe, expect, test } from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import { getMerkleRoot } from "../../src/cryptography/merkle";
import { crypto_hash_sha512_BYTES } from "../../src/cryptography/interfaces";
import { hashMerkleLeafWasm } from "../../src/utils/leafHash";
import {
  deserializeMetadata,
  serializeMetadata,
} from "../../src/utils/metadata";
import { MessageType } from "../../src/utils/messageTypes";
import { uint8ArrayToHex } from "../../src/utils/uint8array";
import {
  CHUNK_LEN,
  MAX_BUFFERED_AMOUNT,
  METADATA_LEN,
} from "../../src/utils/constants";
import { planImmediatePass } from "../../src/handlers/immediateSendOrder";
import {
  IMMEDIATE_RESUME_PROTOCOL,
  bindImmediateDisposition,
} from "../../src/handlers/immediateDisposition";
import { installFakeClock, untilTurns } from "../db/fakeClock";

import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type { IRTCDataChannel } from "../../src/api/webrtc/interfaces";
import type { MessageChunkSealer } from "../../src/handlers/messageChunkCrypto";
import type { NewChunk } from "../../src/db/types";

// SEC-SDK-2, the sender's half: an immediate pass sends its real cells in
// ascending index order (file order), places decoys at positions drawn
// uniformly at random among the pass's sends, and sends a real cell only
// while it is fewer than SEND_RECEIPT_WINDOW cells past the first real cell
// the receiver has not acknowledged.

// handleSendMessage reaches the Redux store, whose keyPair slice reads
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

type SendModule = typeof import("../../src/handlers/handleSendMessage");
let OutboundMessage: SendModule["OutboundMessage"];
let sendChunks: SendModule["sendChunks"];
let SEND_RECEIPT_WINDOW: number;
let SEND_WINDOW_STALL_MS: number;
let compileChannelMessageLabel: (typeof import("../../src/utils/channelLabel"))["compileChannelMessageLabel"];
let module: LibCrypto;

beforeAll(async () => {
  module = await loadTestModule();
  await import("../../src/store");
  ({ OutboundMessage, SEND_RECEIPT_WINDOW, SEND_WINDOW_STALL_MS, sendChunks } =
    await import("../../src/handlers/handleSendMessage"));
  ({ compileChannelMessageLabel } =
    await import("../../src/utils/channelLabel"));
});

const TRANSFER_ID = "c9".repeat(32);
const HASH_HEX = "e9".repeat(64);
const REAL_LENGTH = 100;

const cleanups: (() => void)[] = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

/** Stage cells as splitToChunks does: the reals first, then the decoys. */
const stage = async (
  reals: number,
  decoys: number,
  swap?: [number, number],
) => {
  const totalChunks = reals + decoys;
  const totalSize = reals * REAL_LENGTH;
  const hash = crypto.getRandomValues(new Uint8Array(crypto_hash_sha512_BYTES));
  const rows = new Map<number, NewChunk>();
  const leaves = new Uint8Array(totalChunks * crypto_hash_sha512_BYTES);
  // A real cell's range is REAL_LENGTH; a decoy's is longer than the message.
  const isReal = (i: number) => {
    const at = swap && swap.includes(i) ? swap[swap.indexOf(i) ^ 1] : i;
    return at < reals;
  };
  for (let i = 0; i < totalChunks; i++) {
    const data = crypto.getRandomValues(new Uint8Array(CHUNK_LEN));
    const leaf = hashMerkleLeafWasm(data, module);
    leaves.set(leaf, i * crypto_hash_sha512_BYTES);
    rows.set(i, {
      transferId: TRANSFER_ID,
      hash: HASH_HEX,
      merkleRoot: "",
      chunkIndex: i,
      leafHash: uint8ArrayToHex(leaf),
      receiptToken: "",
      data: data.buffer as ArrayBuffer,
      metadata: serializeMetadata({
        schemaVersion: 1,
        messageType: MessageType.Text,
        hash,
        name: "c9",
        totalSize,
        date: new Date(0),
        chunkStartIndex: 10,
        chunkEndIndex: isReal(i) ? 10 + REAL_LENGTH : 10 + totalSize + 1,
        chunkIndex: i,
      }).buffer as ArrayBuffer,
      merkleProof: new ArrayBuffer(0),
    });
  }
  const merkleRoot = await getMerkleRoot(leaves, module);
  // Every staged cell the pass reads, in order.
  const reads: number[] = [];
  const message = new OutboundMessage({
    transferId: TRANSFER_ID,
    hashHex: HASH_HEX,
    merkleRoot,
    totalChunks,
    chunkHashes: leaves,
    merkleModule: module,
    store: {
      get: async (_id, index) => {
        reads.push(index);
        await Promise.resolve();
        const row = rows.get(index);
        return row ? structuredClone(row) : undefined;
      },
      put: async (chunk) => {
        rows.set(chunk.chunkIndex, structuredClone(chunk));
      },
    },
  });
  cleanups.push(() => message.close());
  const sent: number[] = [];
  const channel = {
    label: await compileChannelMessageLabel(
      "chat",
      uint8ArrayToHex(merkleRoot),
    ),
    readyState: "open",
    bufferedAmount: 0,
    bufferedAmountLowThreshold: 0,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    send: (data: ArrayBuffer) => {
      sent.push(
        deserializeMetadata(new Uint8Array(data).subarray(0, METADATA_LEN))
          .chunkIndex,
      );
    },
  } as unknown as IRTCDataChannel;
  return { message, channel, sent, totalChunks, merkleRoot, reads };
};

// Cells go out as plaintext, so the test reads each cell's metadata.
const sealer: MessageChunkSealer = {
  seal: (chunk) => chunk.slice(),
  wipe: () => undefined,
};

describe("planImmediatePass", () => {
  // Over TRIALS passes each order's count is binomial; BOUND is about seven
  // standard deviations of it, so a fair placement fails one run in billions.
  const TRIALS = 30_000;

  test("one real and two decoys: each of the three orders about a third of the time", () => {
    const counts = new Map<string, number>();
    for (let trial = 0; trial < TRIALS; trial++) {
      const key = planImmediatePass([0], [1, 2]).join(",");
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    // σ = sqrt(30,000 × 1/3 × 2/3) ≈ 81.6; the bound is 600 (about 7.3 σ).
    expect([...counts.keys()].sort()).toEqual(["0,1,2", "1,0,2", "1,2,0"]);
    for (const count of counts.values())
      expect(Math.abs(count - TRIALS / 3)).toBeLessThan(600);
  });

  test("two reals and two decoys: each of the six placements about a sixth of the time", () => {
    const counts = new Map<string, number>();
    for (let trial = 0; trial < TRIALS; trial++) {
      const order = planImmediatePass([0, 1], [2, 3]);
      // Reals stay ascending and decoys keep their order.
      expect(order.filter((index) => index < 2)).toEqual([0, 1]);
      expect(order.filter((index) => index >= 2)).toEqual([2, 3]);
      const key = order.map((index) => (index < 2 ? "R" : "D")).join("");
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    // σ = sqrt(30,000 × 1/6 × 5/6) ≈ 64.5; the bound is 450 (about 7 σ).
    expect(counts.size).toBe(6);
    for (const count of counts.values())
      expect(Math.abs(count - TRIALS / 6)).toBeLessThan(450);
  });

  test("with no decoys the pass is the reals, ascending", () => {
    expect(planImmediatePass([0, 1, 2, 5, 9], [])).toEqual([0, 1, 2, 5, 9]);
  });
});

describe("sendChunks sends real cells in file order", () => {
  test("the first pass sends every real ascending, with the decoys among them", async () => {
    const decoyPatterns = new Set<string>();
    for (let pass = 0; pass < 40; pass++) {
      const { message, channel, sent, totalChunks } = await stage(6, 3);
      await sendChunks(channel, sealer, message);
      expect([...sent].sort((a, b) => a - b)).toEqual(
        Array.from({ length: totalChunks }, (_, i) => i),
      );
      expect(sent.filter((index) => index < 6)).toEqual([0, 1, 2, 3, 4, 5]);
      decoyPatterns.add(sent.map((index) => (index < 6 ? "R" : "D")).join(""));
      message.close();
    }
    // 84 placements are possible; 40 passes all at the tail would be the
    // shuffle-free bug.
    expect(decoyPatterns.size).toBeGreaterThan(1);
  });

  test("a retransmit pass sends the unacknowledged reals ascending and no decoy", async () => {
    const { message, channel, sent } = await stage(8, 2);
    await sendChunks(channel, sealer, message);
    sent.length = 0;
    await sendChunks(
      channel,
      sealer,
      message,
      undefined,
      new Set([0, 2, 3, 5, 7]),
    );
    expect(sent).toEqual([1, 4, 6]);
  });

  test("a staged decoy before a real is refused, not sent out of order", async () => {
    const { message, channel } = await stage(4, 1, [2, 4]);
    await expect(sendChunks(channel, sealer, message)).rejects.toThrow(
      "not the real chunks followed by decoys",
    );
  });
});

describe("the receipt window counts from the first unacknowledged real", () => {
  const receiptsAckingAllBut = (held: Set<number>, acked: Set<number>) => {
    const wakers = new Set<() => void>();
    return {
      ack: (index: number) => {
        acked.add(index);
        for (const wake of [...wakers]) wake();
      },
      waiting: () => wakers.size,
      receipts: {
        count: () => acked.size,
        isAcked: (index: number) => acked.has(index),
        subscribe: (wake: () => void) => {
          wakers.add(wake);
          return () => {
            wakers.delete(wake);
          };
        },
      },
      held,
    };
  };

  const start = async (
    held: Set<number>,
    cells = SEND_RECEIPT_WINDOW + 8,
    decoys = 0,
  ) => {
    const clock = installFakeClock();
    cleanups.push(clock.restore);
    const { message, channel, sent, reads } = await stage(cells, decoys);
    const acked = new Set<number>();
    const io = receiptsAckingAllBut(held, acked);
    // The receiver acknowledges every cell at once, except those held back.
    const send = channel.send.bind(channel);
    (channel as { send: (data: ArrayBuffer) => void }).send = (data) => {
      send(data);
      const index = sent.at(-1)!;
      if (!io.held.has(index)) io.ack(index);
    };
    let done = false;
    const pass = sendChunks(
      channel,
      sealer,
      message,
      undefined,
      undefined,
      io.receipts,
    ).then(() => {
      done = true;
    });
    // Waits until the pass is parked: it has sent `count` cells and its
    // window wait has subscribed for a receipt.
    const parkedAfter = (count: number) =>
      untilTurns(() => sent.length === count && io.waiting() > 0);
    return {
      clock,
      cells,
      channel,
      reads,
      sent,
      io,
      pass,
      done: () => done,
      parkedAfter,
    };
  };

  test("a lost receipt costs one stall: the first unacknowledged cell is sent again", async () => {
    const run = await start(new Set([0]));
    await run.parkedAfter(SEND_RECEIPT_WINDOW);
    // Cells 0..31 went out; cell 32 is SEND_RECEIPT_WINDOW past cell 0.
    expect(run.sent).toEqual(
      Array.from({ length: SEND_RECEIPT_WINDOW }, (_, i) => i),
    );
    // One stall interval, and cell 0 goes out again, not cell 32.
    run.clock.advance(SEND_WINDOW_STALL_MS);
    await run.parkedAfter(SEND_RECEIPT_WINDOW + 1);
    expect(run.sent.at(-1)).toBe(0);
    // Its receipt arrives: the window moves and the pass completes.
    run.io.ack(0);
    await run.pass;
    expect(run.done()).toBe(true);
    expect(run.sent).toEqual([
      ...Array.from({ length: SEND_RECEIPT_WINDOW }, (_, i) => i),
      0,
      ...Array.from(
        { length: run.cells - SEND_RECEIPT_WINDOW },
        (_, i) => SEND_RECEIPT_WINDOW + i,
      ),
    ]);
  });

  test("a cell still unacknowledged after its resend ends the pass, with nothing sent past the window", async () => {
    const run = await start(new Set([0]));
    await run.parkedAfter(SEND_RECEIPT_WINDOW);
    run.clock.advance(SEND_WINDOW_STALL_MS);
    await run.parkedAfter(SEND_RECEIPT_WINDOW + 1);
    run.clock.advance(SEND_WINDOW_STALL_MS);
    await run.pass;
    expect(run.done()).toBe(true);
    // Two intervals, one resend; the caller's retransmit pass does the rest.
    expect(run.sent).toEqual([
      ...Array.from({ length: SEND_RECEIPT_WINDOW }, (_, i) => i),
      0,
    ]);
  });

  // Review of item 1, fix round 2, F2.
  test("every unacknowledged cell below the window's end goes out again together, once", async () => {
    const lost = [0, 3, 7, 20];
    const run = await start(new Set(lost));
    await run.parkedAfter(SEND_RECEIPT_WINDOW);
    // One stall interval: all four go out again, in order, before cell 32,
    // and the pass waits again.
    run.clock.advance(SEND_WINDOW_STALL_MS);
    await untilTurns(
      () => run.sent.length > SEND_RECEIPT_WINDOW && run.io.waiting() > 0,
    );
    expect(run.sent.slice(SEND_RECEIPT_WINDOW)).toEqual(lost);
    for (const index of lost) run.io.ack(index);
    await run.pass;
    expect(run.sent).toHaveLength(run.cells + lost.length);
  });

  test("a pass that ends early still sends the decoys it had not reached", async () => {
    // Decoys sit at random positions; over four passes some are always
    // after the 33rd real, where this pass stops (about 1 in 80 per pass
    // has none there).
    for (let pass = 0; pass < 4; pass++) {
      const reals = 40;
      const decoys = 30;
      const run = await start(new Set([0]), reals, decoys);
      await untilTurns(
        () =>
          run.sent.filter((index) => index < reals).length ===
            SEND_RECEIPT_WINDOW && run.io.waiting() > 0,
      );
      run.clock.advance(SEND_WINDOW_STALL_MS);
      await untilTurns(
        () =>
          run.sent.filter((index) => index === 0).length === 2 &&
          run.io.waiting() > 0,
      );
      run.clock.advance(SEND_WINDOW_STALL_MS);
      await run.pass;
      // Every decoy went out once; no real past the window did.
      expect(
        run.sent.filter((index) => index >= reals).sort((a, b) => a - b),
      ).toEqual(Array.from({ length: decoys }, (_, i) => reals + i));
      expect(run.sent.filter((index) => index < reals)).toEqual([
        ...Array.from({ length: SEND_RECEIPT_WINDOW }, (_, i) => i),
        0,
      ]);
      run.clock.restore();
    }
  });

  test("a real cell acknowledged while it waits for the window is not sent", async () => {
    const run = await start(new Set([0, SEND_RECEIPT_WINDOW]));
    await run.parkedAfter(SEND_RECEIPT_WINDOW);
    // Cell 32 waits. Its receipt comes in first (a replayed one), then cell
    // 0's, which opens the window: cell 32 is not needed any more.
    run.io.ack(SEND_RECEIPT_WINDOW);
    run.io.ack(0);
    await run.pass;
    // Nothing even reads it.
    expect(run.reads).not.toContain(SEND_RECEIPT_WINDOW);
    expect(run.sent).not.toContain(SEND_RECEIPT_WINDOW);
    expect(run.sent).toHaveLength(run.cells - 1);
  });

  test("a real cell acknowledged while it waits for the send buffer is not sent", async () => {
    const run = await start(new Set());
    // The channel's buffer is full when cell 6 is about to go out.
    let full = true;
    let waited = 0;
    Object.defineProperty(run.channel, "bufferedAmount", {
      configurable: true,
      get: () => {
        if (run.sent.length !== 6 || !full) return 0;
        waited += 1;
        return MAX_BUFFERED_AMOUNT;
      },
    });
    await untilTurns(() => waited > 0);
    // Cell 6's receipt comes in (a replayed one), then the buffer drains.
    run.io.ack(6);
    full = false;
    run.clock.advance(1_000);
    await run.pass;
    expect(run.sent).not.toContain(6);
    expect(run.sent).toHaveLength(run.cells - 1);
  });

  test("a receiver that answers none of a window of cells ends the pass in one interval", async () => {
    const clock = installFakeClock();
    cleanups.push(clock.restore);
    const { message, channel, sent, merkleRoot } = await stage(
      SEND_RECEIPT_WINDOW + 8,
      0,
    );
    // A channel with the resume protocol, whose receiver never answers.
    (channel as { protocol: string }).protocol = IMMEDIATE_RESUME_PROTOCOL;
    bindImmediateDisposition(channel, merkleRoot, false, () => true, {
      received: 0,
      settled: 0,
    });
    const io = receiptsAckingAllBut(new Set(), new Set());
    let done = false;
    void sendChunks(
      channel,
      sealer,
      message,
      undefined,
      undefined,
      io.receipts,
    ).then(() => {
      done = true;
    });
    await untilTurns(
      () => sent.length === SEND_RECEIPT_WINDOW && io.waiting() > 0,
    );
    clock.advance(SEND_WINDOW_STALL_MS);
    // The pass ends, or sends again and waits again.
    await untilTurns(
      () => done || (sent.length > SEND_RECEIPT_WINDOW && io.waiting() > 0),
    );
    expect(done).toBe(true);
    // A window of cells and nothing more: no resend into a queue nobody
    // drains, no cell past the window.
    expect(sent).toEqual(
      Array.from({ length: SEND_RECEIPT_WINDOW }, (_, i) => i),
    );
    // Those cells were written off, so the retransmit loop's next pass may
    // send a window again rather than wait on cells nobody will answer.
    sent.length = 0;
    const next = sendChunks(
      channel,
      sealer,
      message,
      undefined,
      new Set(),
      io.receipts,
    );
    await untilTurns(
      () => sent.length === SEND_RECEIPT_WINDOW && io.waiting() > 0,
    );
    clock.advance(SEND_WINDOW_STALL_MS);
    await next;
    expect(sent).toHaveLength(SEND_RECEIPT_WINDOW);
  });

  test("a resume pass does not send reals the receiver already acknowledged", async () => {
    const { message, channel, sent } = await stage(8, 2);
    const acked = new Set([0, 1, 2, 5]);
    const io = receiptsAckingAllBut(new Set(), acked);
    await sendChunks(
      channel,
      sealer,
      message,
      undefined,
      undefined,
      io.receipts,
    );
    expect(sent.filter((index) => index < 8)).toEqual([3, 4, 6, 7]);
    // The decoys of a first pass still go out.
    expect(sent.filter((index) => index >= 8).sort()).toEqual([8, 9]);
  });
});
