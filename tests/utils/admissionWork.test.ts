import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { solveAdmissionWork } from "../../src/utils/admissionWork";

// A puzzle whose answer is far into the search (nonce 323,910).
const puzzle = {
  challenge: "p2party admission turn vector 20",
  difficulty: 16,
  expiresAt: 1,
};
const answer = { challenge: puzzle.challenge, nonce: "000000000004f146" };

/** Chromium resolves a digest without giving the event loop a turn: a search
 * on the page holds it until the search ends. This digest does the same. */
const digestWithoutTurns = () =>
  spyOn(crypto.subtle, "digest").mockImplementation(
    async (_algorithm, data) =>
      Uint8Array.from(
        createHash("sha512")
          .update(data as Uint8Array)
          .digest(),
      ).buffer,
  );

/** The longest the event loop went without running a timer during `work`. */
async function longestHold(work: () => Promise<unknown>) {
  let last = performance.now(),
    longest = 0;
  const timer = setInterval(() => {
    const now = performance.now();
    longest = Math.max(longest, now - last);
    last = now;
  }, 2);
  try {
    const result = await work();
    return { result, longest: Math.max(longest, performance.now() - last) };
  } finally {
    clearInterval(timer);
  }
}

describe("admission work", () => {
  const worker = globalThis.Worker;
  afterEach(() => {
    globalThis.Worker = worker;
  });

  test("runs in a worker: the page's event loop is never held 50 ms", async () => {
    const digest = digestWithoutTurns();
    try {
      const { result, longest } = await longestHold(() =>
        solveAdmissionWork(puzzle),
      );
      expect(result).toEqual(answer);
      expect(longest).toBeLessThan(50);
    } finally {
      digest.mockRestore();
    }
  });

  test("without a worker, the search gives the event loop a turn every few ms", async () => {
    // @ts-expect-error: a runtime without workers.
    globalThis.Worker = undefined;
    const digest = digestWithoutTurns();
    try {
      const { result, longest } = await longestHold(() =>
        solveAdmissionWork(puzzle),
      );
      expect(result).toEqual(answer);
      expect(longest).toBeLessThan(50);
    } finally {
      digest.mockRestore();
    }
  });

  test("a worker that cannot start leaves the search to the page", async () => {
    globalThis.Worker = class {
      constructor() {
        throw new DOMException("Refused by the policy.", "SecurityError");
      }
    } as unknown as typeof Worker;
    expect(await solveAdmissionWork(puzzle)).toEqual(answer);
  });

  test("stops when it is cancelled, in a worker and without one", async () => {
    for (const runtime of [worker, undefined]) {
      // @ts-expect-error: a runtime without workers.
      globalThis.Worker = runtime;
      const stop = new AbortController();
      const solving = solveAdmissionWork(
        { ...puzzle, difficulty: 24 },
        { signal: stop.signal },
      );
      setTimeout(() => stop.abort(Error("cancelled")), 20);
      await expect(solving).rejects.toThrow("cancelled");
    }
  });
});
