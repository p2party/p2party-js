import { describe, expect, test } from "bun:test";

import { prepareWork } from "../../src/cryptography/preparedWork";

const secret = () => ({ bytes: new Uint8Array(32).fill(7) });
const wipe = (value: { bytes: Uint8Array }) => value.bytes.fill(0);

describe("prepared work", () => {
  test("one take owns the result; a second take gets nothing", async () => {
    const value = secret();
    const work = prepareWork(async () => value, wipe);
    expect(await work.take()).toBe(value);
    expect(await work.take()).toBeNull();
    work.cancel();
    expect(value.bytes.every((byte) => byte === 7)).toBe(true);
  });

  test("a cancel wipes a finished result at once, and a late one on arrival", async () => {
    const finished = secret();
    const early = prepareWork(async () => finished, wipe);
    await new Promise((resolve) => setTimeout(resolve, 0));
    early.cancel();
    expect(finished.bytes.some(Boolean)).toBe(false);
    expect(await early.take()).toBeNull();

    const late = secret();
    const gate = Promise.withResolvers<void>();
    const pending = prepareWork(async () => {
      await gate.promise;
      return late;
    }, wipe);
    pending.cancel();
    pending.cancel();
    gate.resolve();
    expect(await pending.take()).toBeNull();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(late.bytes.some(Boolean)).toBe(false);
  });

  test("failed work yields null, so the caller computes it", async () => {
    const work = prepareWork<{ bytes: Uint8Array }>(async () => {
      throw new Error("worker gone");
    }, wipe);
    expect(await work.take()).toBeNull();
  });
});
