import { describe, expect, test } from "bun:test";

import { fillRandomBytesInto, randomBytes } from "../src/random";

describe("fillRandomBytesInto", () => {
  test("never gives WebCrypto the WebAssembly-backed destination", () => {
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    const destination = new Uint8Array(memory.buffer, 32, 32);
    let capturedTemporary: Uint8Array | undefined;

    fillRandomBytesInto(destination, (temporary) => {
      // Model Chromium 147/149's rejected BufferSource boundary.
      if (temporary.buffer === memory.buffer)
        throw new DOMException(
          "Resizable WebAssembly buffers are not accepted",
          "TypeError",
        );
      capturedTemporary = temporary;
      temporary.fill(0xa5);
    });

    expect(capturedTemporary).toBeDefined();
    expect(capturedTemporary?.buffer).not.toBe(memory.buffer);
    expect(destination.every((byte) => byte === 0xa5)).toBe(true);
    expect(capturedTemporary?.every((byte) => byte === 0)).toBe(true);
  });

  test("wipes the fixed-buffer temporary when entropy generation throws", () => {
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    const destination = new Uint8Array(memory.buffer, 64, 32).fill(0x3c);
    let capturedTemporary: Uint8Array | undefined;

    expect(() =>
      fillRandomBytesInto(destination, (temporary) => {
        capturedTemporary = temporary;
        temporary.fill(0x7e);
        throw new DOMException("entropy source failed", "OperationError");
      }),
    ).toThrow("entropy source failed");

    expect(destination.every((byte) => byte === 0x3c)).toBe(true);
    expect(capturedTemporary?.every((byte) => byte === 0)).toBe(true);
  });
});

describe("randomBytes", () => {
  test("fills any length, 65,536 bytes per call to getRandomValues", () => {
    const original = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    const calls: number[] = [];
    globalThis.crypto.getRandomValues = (<T extends ArrayBufferView | null>(
      array: T,
    ): T => {
      calls.push((array as unknown as Uint8Array).length);
      return original(array as never) as T;
    }) as typeof globalThis.crypto.getRandomValues;
    try {
      expect(randomBytes(0)).toEqual(new Uint8Array(0));
      expect(calls).toEqual([]);
      const bytes = randomBytes(200_000);
      expect(bytes.length).toBe(200_000);
      expect(calls).toEqual([65_536, 65_536, 65_536, 3_392]);
      // Each chunk was filled: none of them is all zeros.
      for (let offset = 0; offset < bytes.length; offset += 65_536)
        expect(
          bytes.subarray(offset, offset + 65_536).some((byte) => byte !== 0),
        ).toBe(true);
    } finally {
      globalThis.crypto.getRandomValues = original;
    }
  });

  test("names a missing WebCrypto", () => {
    const original = globalThis.crypto.getRandomValues;
    (globalThis.crypto as { getRandomValues?: unknown }).getRandomValues =
      undefined;
    try {
      expect(() => randomBytes(4)).toThrow(
        "Web Crypto secure randomness is unavailable",
      );
    } finally {
      globalThis.crypto.getRandomValues = original;
    }
  });
});
