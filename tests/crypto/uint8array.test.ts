import { describe, expect, test } from "bun:test";

import { hexToUint8Array, uint8ArrayToHex } from "../../src/crypto/uint8array";

describe("hexToUint8Array", () => {
  test("decodes ordinary and 0x-prefixed hex", () => {
    expect(hexToUint8Array("00aaff")).toEqual(
      new Uint8Array([0x00, 0xaa, 0xff]),
    );
    expect(hexToUint8Array("0xA5")).toEqual(new Uint8Array([0xa5]));
  });

  test("retains odd leading nibbles, mixed case and typed-array offsets", () => {
    expect(hexToUint8Array("0xAbF")).toEqual(new Uint8Array([10, 191]));
    const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
    const view = bytes.subarray(7, 249);
    expect(hexToUint8Array(uint8ArrayToHex(view))).toEqual(view);
    expect(uint8ArrayToHex(bytes.subarray(0, 0))).toBe("");
  });

  test("older runtimes encode and decode the same bytes", () => {
    const encode = Object.getOwnPropertyDescriptor(
      Uint8Array.prototype,
      "toHex",
    );
    const decode = Object.getOwnPropertyDescriptor(Uint8Array, "fromHex");
    try {
      Reflect.deleteProperty(Uint8Array.prototype, "toHex");
      Reflect.deleteProperty(Uint8Array, "fromHex");
      const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
      const text = uint8ArrayToHex(bytes);
      expect(text).toBe(Buffer.from(bytes).toString("hex"));
      expect(hexToUint8Array(text.toUpperCase())).toEqual(bytes);
      expect(hexToUint8Array("0xaBc")).toEqual(new Uint8Array([10, 188]));
      expect(() => hexToUint8Array("0x1x")).toThrow("non-hex");
    } finally {
      if (encode) Object.defineProperty(Uint8Array.prototype, "toHex", encode);
      if (decode) Object.defineProperty(Uint8Array, "fromHex", decode);
    }
  });

  test("rejects punctuation instead of silently skipping it", () => {
    expect(() => hexToUint8Array("aa:bb")).toThrow("non-hex");
    expect(() => hexToUint8Array("aa-bb")).toThrow("non-hex");
    expect(() => hexToUint8Array("aa!bb")).toThrow("non-hex");
    expect(() => hexToUint8Array("")).toThrow("No hex");
  });
});
