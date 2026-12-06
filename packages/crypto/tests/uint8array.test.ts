import { describe, expect, test } from "bun:test";

import { bytesEqual, joinBytes } from "../src/uint8array";

describe("joinBytes", () => {
  test("joins parts in order, views included, into a fresh array", () => {
    const bytes = Uint8Array.from({ length: 16 }, (_, i) => i);
    const joined = joinBytes(bytes.subarray(2, 5), new Uint8Array(0), bytes);
    expect([...joined]).toEqual([2, 3, 4, ...bytes]);
    expect(joined.buffer).not.toBe(bytes.buffer);
    expect(joinBytes().length).toBe(0);
  });

  test("refuses a part that is not a Uint8Array", () => {
    expect(() => joinBytes("ab" as unknown as Uint8Array)).toThrow(TypeError);
    expect(() =>
      joinBytes(new Uint8Array(1), [1] as unknown as Uint8Array),
    ).toThrow(TypeError);
  });
});

describe("bytesEqual", () => {
  test("compares contents, not views or buffers", () => {
    const a = Uint8Array.of(1, 2, 3, 4);
    expect(bytesEqual(a, Uint8Array.of(1, 2, 3, 4))).toBe(true);
    expect(bytesEqual(a.subarray(1), Uint8Array.of(2, 3, 4))).toBe(true);
    expect(bytesEqual(a, Uint8Array.of(1, 2, 3, 5))).toBe(false);
    expect(bytesEqual(a, a.subarray(0, 3))).toBe(false);
    expect(bytesEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
  });
});
