import { expect, test, spyOn } from "bun:test";
import { TextBoardError, type TextBoard } from "../src/textBoard";
import { TextPostSchedule, TextReader } from "../src/textCopies";

test("server deadlines apply to one replica and are shared across queued copies", async () => {
  const clock = spyOn(Date, "now").mockReturnValue(100);
  try {
    const posts = new TextPostSchedule();
    const cell = new Uint8Array(64);
    const signal = new AbortController().signal;
    let attempts = 0;
    const full: TextBoard = {
      async post() {
        attempts++;
        if (attempts === 1) throw new TextBoardError("full", 429, 60);
      },
      async read() {
        return [];
      },
    };
    const healthy = { ...full, async post() {} };
    expect(await posts.post(full, cell, signal)).toBe(false);
    clock.mockReturnValue(60099);
    expect(await posts.post(full, cell, signal)).toBe(false);
    expect(attempts).toBe(1);
    expect(await posts.post(healthy, cell, signal)).toBe(true);
    clock.mockReturnValue(61100);
    expect(await posts.post(full, cell, signal)).toBe(true);
    expect(attempts).toBe(2);
  } finally {
    clock.mockRestore();
  }
});

test("a reader honors Retry-After with an upper bound and keeps its cursor", async () => {
  const clock = spyOn(Date, "now").mockReturnValue(0);
  try {
    const positions: bigint[] = [];
    const reader = new TextReader(
      {
        async post() {},
        async read(cursor) {
          positions.push(cursor);
          if (!cursor) return [{ cursor: 9n, cell: new Uint8Array(42) }];
          if (positions.length === 2)
            throw new TextBoardError("busy", 503, 10000000);
          return [];
        },
      },
      new AbortController().signal,
    );
    await expect(reader.scan(async () => {})).rejects.toThrow("busy");
    clock.mockReturnValue(299_999);
    expect(reader.due()).toBe(false);
    clock.mockReturnValue(300_000);
    expect(reader.due()).toBe(true);
    await reader.scan(async () => {});
    expect(positions).toEqual([0n, 9n, 9n]);
  } finally {
    clock.mockRestore();
  }
});
