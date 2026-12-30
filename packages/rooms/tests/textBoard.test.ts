import { describe, expect, spyOn, test } from "bun:test";
import {
  createTextBoard,
  TEXT_BOARD_MAX_BYTES,
  TEXT_BOARD_PAGE,
  TextBoardError,
} from "../src/textBoard";

const origin = "https://board.example";
const url = origin + "/service/text/v1";
const board = createTextBoard(origin);
const signal = new AbortController().signal;
const headers = { "Content-Type": "application/octet-stream" };

function rows(...positions: bigint[]) {
  const bytes = new Uint8Array(
    positions.reduce((n, _, i) => n + 12 + 29 + i, 0),
  );
  const view = new DataView(bytes.buffer);
  let offset = 0;
  positions.forEach((cursor, i) => {
    view.setBigUint64(offset, cursor);
    view.setUint32(offset + 8, 29 + i);
    bytes.fill(i + 1, offset + 12, offset + 12 + 29 + i);
    offset += 12 + 29 + i;
  });
  return bytes;
}

function commitments(...positions: bigint[]) {
  const bytes = new Uint8Array(positions.length * 40);
  const view = new DataView(bytes.buffer);
  positions.forEach((cursor, i) => {
    view.setBigUint64(i * 40, cursor);
    bytes.fill(i + 1, i * 40 + 8, (i + 1) * 40);
  });
  return bytes;
}

describe("public text board", () => {
  test("sends opaque cells and reads the public cursor without credentials or a referrer", async () => {
    const request = spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { headers }));
    try {
      expect(TEXT_BOARD_MAX_BYTES).toBe(524288);
      expect(TEXT_BOARD_PAGE).toBe(256);
      const cell = crypto.getRandomValues(new Uint8Array(29));
      await board.post(cell, signal);
      const after = (1n << 63n) - 1n;
      expect(await board.read(after, signal)).toEqual([]);
      const common = {
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: expect.any(AbortSignal),
      } as const;
      expect(request.mock.calls).toEqual([
        [url, { ...common, method: "POST", headers, body: cell }],
        [
          url + "/9223372036854775807",
          {
            ...common,
            method: "GET",
            headers: {
              Accept:
                "application/octet-stream; rows=256, application/octet-stream",
            },
          },
        ],
      ]);
    } finally {
      request.mockRestore();
    }
  });

  test("reads a legacy 32-row response without a probe or retry", async () => {
    const positions = Array.from({ length: 32 }, (_, i) => BigInt(i + 1));
    const request = spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(rows(...positions), { headers }),
    );
    try {
      const page = await board.read(0n, signal);
      expect(page.map(({ cursor }) => cursor)).toEqual(positions);
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      request.mockRestore();
    }
  });

  test("retains safe integer Retry-After seconds only on 429 and 503", async () => {
    const request = spyOn(globalThis, "fetch");
    try {
      const post = () => board.post(new Uint8Array(29), signal);
      const read = () => board.read(0n, signal);
      const ack = () => board.ack(new Uint8Array(32), signal);
      for (const [run, status, delay, seconds] of [
        [post, 429, "60", 60],
        [read, 503, "5", 5],
        [ack, 429, "1", 1],
        [ack, 202, "1", undefined],
        [read, 503, "0.5", undefined],
        [post, 429, "-1", undefined],
        [post, 429, "9007199254740992", undefined],
        [post, 503, "", undefined],
      ] as const) {
        request.mockResolvedValueOnce(
          new Response(null, { status, headers: { "Retry-After": delay } }),
        );
        const error = await run().catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(TextBoardError);
        expect((error as TextBoardError).status).toBe(status);
        expect((error as TextBoardError).retryAfterSeconds).toBe(seconds);
      }
    } finally {
      request.mockRestore();
    }
  });

  test("posts only the proof and downloads anonymous public clearances", async () => {
    const request = spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(commitments(3n, 9n), { headers }))
      .mockResolvedValueOnce(new Response(null, { headers }))
      .mockResolvedValueOnce(new Response(null, { status: 202 }));
    try {
      const proof = crypto.getRandomValues(new Uint8Array(32));
      await board.ack(proof, signal);
      expect(await board.cleared(1n, signal)).toEqual([
        { cursor: 3n, commitment: new Uint8Array(32).fill(1) },
        { cursor: 9n, commitment: new Uint8Array(32).fill(2) },
      ]);
      expect(await board.cleared(9n, signal)).toEqual([]);
      const common = {
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: expect.any(AbortSignal),
      } as const;
      expect(request.mock.calls).toEqual([
        [url + "/ack", { ...common, method: "POST", headers, body: proof }],
        [url + "/cleared/1", { ...common, method: "GET" }],
        [url + "/cleared/9", { ...common, method: "GET" }],
      ]);
      await expect(board.ack(proof, signal)).rejects.toThrow("cleanup");
    } finally {
      request.mockRestore();
    }
  });

  test("reads at most 512 complete 40-byte clearances in ascending cursor order", async () => {
    const positions = Array.from(
      { length: 512 },
      (_, i) => (1n << 54n) + BigInt(2 * i),
    );
    const data = commitments(...positions);
    const stream = new ReadableStream({
      start(controller) {
        for (let i = 0; i < data.length; i += 23)
          controller.enqueue(data.subarray(i, i + 23));
        controller.close();
      },
    });
    const request = spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(stream, { headers }))
      .mockResolvedValueOnce(new Response("wrong MIME"));
    try {
      const page = await board.cleared(1n, signal);
      expect(page.map(({ cursor }) => cursor)).toEqual(positions);
      expect(page[510].commitment).toEqual(new Uint8Array(32).fill(255));
      await expect(board.cleared(1n, signal)).rejects.toThrow("response");
      for (const bytes of [
        commitments(0n),
        commitments(1n),
        commitments(2n, 2n),
        commitments(3n, 2n),
        commitments(1n << 63n),
        commitments(2n).slice(0, -1),
        commitments(2n).slice(0, 7),
        new Uint8Array(data.length + 1),
      ]) {
        request.mockResolvedValueOnce(new Response(bytes, { headers }));
        await expect(board.cleared(1n, signal)).rejects.toThrow();
      }
    } finally {
      request.mockRestore();
    }
  });

  test("rejects unsafe origins and malformed inputs before any request", async () => {
    const request = spyOn(globalThis, "fetch").mockRejectedValue(
      Error("unexpected"),
    );
    try {
      for (const value of [
        "http://board.example",
        "https://name@board.example",
        origin + "/path",
        origin + "?name=x",
        origin + "#secret",
      ])
        expect(() => createTextBoard(value)).toThrow("origin");
      for (const size of [0, 28, 524289])
        await expect(board.post(new Uint8Array(size), signal)).rejects.toThrow(
          "cell",
        );
      for (const size of [0, 31, 33])
        await expect(board.ack(new Uint8Array(size), signal)).rejects.toThrow(
          "proof",
        );
      for (const cursor of [-1n, 1n << 63n]) {
        await expect(board.read(cursor, signal)).rejects.toThrow("cursor");
        await expect(board.cleared(cursor, signal)).rejects.toThrow("cursor");
      }
      const aborted = AbortSignal.abort(Error("left"));
      await expect(board.cleared(0n, aborted)).rejects.toThrow("left");
      await expect(board.ack(new Uint8Array(32), aborted)).rejects.toThrow(
        "left",
      );
      await expect(board.read(0n, aborted)).rejects.toThrow("left");
      await expect(board.post(new Uint8Array(29), aborted)).rejects.toThrow(
        "left",
      );
      expect(request).not.toHaveBeenCalled();
    } finally {
      request.mockRestore();
    }
  });

  test("accepts a full page split across arbitrary chunk boundaries, with gaps and exact bigints", async () => {
    const positions = Array.from(
      { length: 256 },
      (_, i) => (1n << 55n) + BigInt(3 * i),
    );
    const data = rows(...positions);
    const stream = new ReadableStream({
      start(controller) {
        for (let i = 0; i < data.length; i += 17)
          controller.enqueue(data.subarray(i, i + 17));
        controller.close();
      },
    });
    const request = spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(stream, { headers }),
    );
    try {
      const page = await board.read(0n, signal);
      expect(request.mock.calls[0][0]).toBe(url + "/0");
      expect(page.map(({ cursor }) => cursor)).toEqual(positions);
      page.forEach(({ cell }, i) => {
        expect(cell.byteLength).toBe(29 + i);
        expect(cell.every((b) => b === (i + 1) % 256)).toBe(true);
      });
    } finally {
      request.mockRestore();
    }
  });

  test("accepts a one MiB page including both headers and a maximum-sized cell", async () => {
    const data = new Uint8Array(1024 * 1024);
    const view = new DataView(data.buffer);
    const second = 12 + 524288;
    view.setBigUint64(0, 1n);
    view.setUint32(8, 524288);
    view.setBigUint64(second, 2n);
    view.setUint32(second + 8, 524288 - 24);
    const request = spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(data, { headers }),
    );
    try {
      const page = await board.read(0n, signal);
      expect(page.map(({ cell }) => cell.length)).toEqual([
        524288,
        524288 - 24,
      ]);
    } finally {
      request.mockRestore();
    }
  });

  test("refuses failed storage, nonbinary responses and invalid or repeated cursors", async () => {
    const request = spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 202 }))
      .mockResolvedValueOnce(new Response(null, { status: 404, headers }))
      .mockResolvedValueOnce(new Response("wrong MIME"));
    try {
      await expect(board.post(new Uint8Array(524288), signal)).rejects.toThrow(
        "storage",
      );
      await expect(board.read(0n, signal)).rejects.toThrow("response");
      await expect(board.read(0n, signal)).rejects.toThrow("response");
      for (const bytes of [
        rows(0n),
        rows(1n),
        rows(2n, 2n),
        rows(3n, 2n),
        rows(1n << 63n),
        rows(2n).slice(0, -1),
        rows(2n).slice(0, 12),
        rows(2n).slice(0, 11),
        rows(...Array.from({ length: 257 }, (_, i) => 2n + BigInt(i))),
      ]) {
        request.mockResolvedValueOnce(new Response(bytes, { headers }));
        await expect(board.read(1n, signal)).rejects.toThrow();
      }
      for (const size of [0, 28, 524289, 0xffffffff]) {
        const bytes = rows(2n);
        new DataView(bytes.buffer).setUint32(8, size);
        request.mockResolvedValueOnce(new Response(bytes, { headers }));
        await expect(board.read(1n, signal)).rejects.toThrow(
          "Invalid text board row",
        );
      }
    } finally {
      request.mockRestore();
    }
  });

  test("stops an oversized response even without a content length or end of stream", async () => {
    let cancelled = false;
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(1024 * 1024 + 1));
      },
      cancel() {
        cancelled = true;
      },
    });
    const request = spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(stream, { headers }),
    );
    try {
      await expect(board.read(0n, signal)).rejects.toThrow("Oversized");
      expect(cancelled).toBe(true);
    } finally {
      request.mockRestore();
    }
  });

  test("both a room closing and the request deadline interrupt a stalled page", async () => {
    const request = spyOn(globalThis, "fetch");
    const timeout = spyOn(AbortSignal, "timeout");
    try {
      for (const reason of ["closed", "deadline"]) {
        const stop = new AbortController();
        const clock = new AbortController();
        timeout.mockReturnValueOnce(clock.signal);
        let cancelled = false;
        const stream = new ReadableStream({
          cancel() {
            cancelled = true;
          },
        });
        request.mockResolvedValueOnce(new Response(stream, { headers }));
        const reading = board.read(0n, stop.signal);
        await Promise.resolve();
        (reason === "closed" ? stop : clock).abort(Error(reason));
        await expect(reading).rejects.toThrow(reason);
        expect(cancelled).toBe(true);
      }
    } finally {
      request.mockRestore();
      timeout.mockRestore();
    }
  });
});
