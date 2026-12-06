import "./support/environment";
import { describe, expect, test } from "bun:test";
import { ControlQueue, EarlyRecords } from "../../src/rooms/groupControlQueue";

const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

describe("the per-link queue of envelope control records", () => {
  test("a flood on one link stays bounded and other links keep moving", async () => {
    const queue = new ControlQueue<string>(32, 5000);
    let peak = 0,
      done = 0;
    const work = () => async () => {
      peak = Math.max(peak, queue.pending("flood"));
      await tick(1);
      done++;
    };
    // The reader of the flooding link awaits each push, as the link does.
    const reader = (async () => {
      for (let i = 0; i < 300; i++)
        expect(await queue.push("flood", work())).toBe(true);
    })();
    await tick(5);
    expect(queue.pending("flood")).toBeLessThanOrEqual(32);
    // Another link's record and a text are not held behind the flood.
    let other = false;
    const started = performance.now();
    expect(
      await queue.push("other", async () => {
        other = true;
      }),
    ).toBe(true);
    await tick(0);
    expect(other).toBe(true);
    expect(performance.now() - started).toBeLessThan(50);
    await reader;
    let drained!: () => void;
    const last = new Promise<void>((r) => (drained = r));
    await queue.push("flood", async () => drained());
    await last;
    expect(peak).toBeLessThanOrEqual(32);
    expect(done).toBe(300);
  });

  test("a backlog that never drains makes the reader drop the link", async () => {
    const queue = new ControlQueue<string>(2, 20);
    const stuck = () => new Promise<void>(() => {});
    expect(await queue.push("a", stuck)).toBe(true);
    expect(await queue.push("a", stuck)).toBe(true);
    expect(await queue.push("a", stuck)).toBe(false);
    expect(queue.pending("a")).toBe(2);
  });
});

describe("records held for a peer being admitted", () => {
  test("a peer whose admission is not pending gets nothing held", () => {
    const early = new EarlyRecords<string, number>();
    expect(early.hold("stranger", 1, false)).toBe(false);
    expect(early.count("stranger")).toBe(0);
  });

  test("a flood from one pending peer cannot evict another's records", () => {
    const early = new EarlyRecords<string, number>(8);
    for (let i = 0; i < 3; i++)
      expect(early.hold("newcomer", i, true)).toBe(true);
    for (let i = 0; i < 1000; i++) early.hold("flooder", i, true);
    expect(early.count("flooder")).toBe(8);
    expect(early.count("newcomer")).toBe(3);
    const ready = early.take(
      (peer) => peer === "newcomer",
      () => true,
    );
    expect(ready).toEqual([
      ["newcomer", 0],
      ["newcomer", 1],
      ["newcomer", 2],
    ]);
    // The flooder kept its first eight, not its last.
    expect(
      early.take(
        () => true,
        () => true,
      ),
    ).toEqual(Array.from({ length: 8 }, (_, i) => ["flooder", i]));
  });

  test("held records expire on insert and on drain, and a failed admission drops them", () => {
    let now = 0;
    const early = new EarlyRecords<string, number>(8, 1000, () => now);
    early.hold("a", 1, true);
    early.hold("b", 1, true);
    now = 999;
    early.hold("c", 1, true);
    expect(early.count("a")).toBe(1);
    now = 1000;
    early.hold("c", 2, true);
    expect(early.count("a")).toBe(0);
    expect(early.count("b")).toBe(0);
    now = 1998;
    expect(
      early.take(
        () => false,
        (peer) => peer !== "c",
      ),
    ).toEqual([]);
    expect(early.count("c")).toBe(0);
    early.hold("d", 1, true);
    early.drop("d");
    expect(early.count("d")).toBe(0);
  });
});
