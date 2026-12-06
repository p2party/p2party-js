import { describe, expect, test } from "bun:test";

import {
  hmacSha512,
  hkdfSha512Expand,
  hkdfSha512Extract,
  sha512,
} from "../src/webCryptoSha512";

const bytes = (value: number, length: number): Uint8Array =>
  new Uint8Array(length).fill(value);

const hex = (value: Uint8Array): string =>
  Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");

describe("WebCrypto SHA-512 input ownership", () => {
  test("SHA-512 and HMAC-SHA-512 match independent standard vectors", async () => {
    expect(hex(await sha512(new TextEncoder().encode("abc")))).toBe(
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    expect(
      hex(
        await hmacSha512(bytes(0x0b, 20), new TextEncoder().encode("Hi There")),
      ),
    ).toBe(
      "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    );
  });

  test("RFC 5869 with SHA-512 agrees with Python's HMAC reference", async () => {
    const ikm = bytes(0x0b, 22);
    const salt = Uint8Array.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    const info = Uint8Array.from([
      240, 241, 242, 243, 244, 245, 246, 247, 248, 249,
    ]);
    const prk = await hkdfSha512Extract(salt, ikm);
    expect(hex(prk)).toBe(
      "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237",
    );
    expect(hex(await hkdfSha512Expand(prk, info, 42))).toBe(
      "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb",
    );
  });

  test("SHA-512 and HMAC snapshot caller bytes before their first await", async () => {
    const hashInput = bytes(0x11, 47);
    const originalHashInput = Uint8Array.from(hashInput);
    const pendingHash = sha512(hashInput);
    hashInput.fill(0xff);
    expect(await pendingHash).toEqual(await sha512(originalHashInput));

    const key = bytes(0x22, 32);
    const message = bytes(0x33, 61);
    const originalKey = Uint8Array.from(key);
    const originalMessage = Uint8Array.from(message);
    const pendingMac = hmacSha512(key, message);
    key.fill(0xee);
    message.fill(0xdd);
    expect(await pendingMac).toEqual(
      await hmacSha512(originalKey, originalMessage),
    );
  });

  test("HKDF Extract and Expand snapshot every caller byte input", async () => {
    const salt = bytes(0x44, 13);
    const ikm = bytes(0x55, 37);
    const originalSalt = Uint8Array.from(salt);
    const originalIkm = Uint8Array.from(ikm);
    const pendingExtract = hkdfSha512Extract(salt, ikm);
    salt.fill(0xcc);
    ikm.fill(0xbb);
    expect(await pendingExtract).toEqual(
      await hkdfSha512Extract(originalSalt, originalIkm),
    );

    const prk = bytes(0x66, 64);
    const info = bytes(0x77, 29);
    const originalPrk = Uint8Array.from(prk);
    const originalInfo = Uint8Array.from(info);
    const pendingExpand = hkdfSha512Expand(prk, info, 96);
    prk.fill(0xaa);
    info.fill(0x99);
    expect(await pendingExpand).toEqual(
      await hkdfSha512Expand(originalPrk, originalInfo, 96),
    );
  });

  test("HKDF Expand enforces its nonempty RFC-bounded output and minimum PRK", async () => {
    const prk = bytes(0x88, 64);
    expect((await hkdfSha512Expand(prk, new Uint8Array(0), 1)).length).toBe(1);
    expect(
      (await hkdfSha512Expand(prk, new Uint8Array(0), 16_320)).length,
    ).toBe(16_320);
    await expect(hkdfSha512Expand(prk, new Uint8Array(0), 0)).rejects.toThrow(
      RangeError,
    );
    await expect(
      hkdfSha512Expand(prk, new Uint8Array(0), 16_321),
    ).rejects.toThrow(RangeError);
    await expect(
      hkdfSha512Expand(bytes(0x88, 31), new Uint8Array(0), 32),
    ).rejects.toThrow("must be at least 64 bytes");
  });

  test("rejects non-byte inputs instead of coercing them", async () => {
    await expect(sha512([1, 2, 3] as unknown as Uint8Array)).rejects.toThrow(
      TypeError,
    );
    await expect(
      hmacSha512(new Uint8Array(32), [1, 2, 3] as unknown as Uint8Array),
    ).rejects.toThrow(TypeError);
    await expect(
      hkdfSha512Extract([1, 2, 3] as unknown as Uint8Array, new Uint8Array(32)),
    ).rejects.toThrow(TypeError);
    await expect(
      hkdfSha512Expand(
        new Uint8Array(32),
        [1, 2, 3] as unknown as Uint8Array,
        32,
      ),
    ).rejects.toThrow(TypeError);
  });
});

describe("sha512, the one SHA-512 digest of the packages", () => {
  test("hashes a view's bytes only, not the buffer around it", async () => {
    const buffer = bytes(0x61, 8);
    buffer.set(new TextEncoder().encode("abc"), 2);
    const view = buffer.subarray(2, 5);
    expect(hex(await sha512(view))).toBe(
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    expect(await sha512(view)).toEqual(
      new Uint8Array(await crypto.subtle.digest("SHA-512", view.slice())),
    );
  });

  test("hashes a view into WebAssembly memory", async () => {
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 2 });
    const view = new Uint8Array(memory.buffer, 16, 3);
    view.set(new TextEncoder().encode("abc"));
    expect(hex(await sha512(view))).toBe(
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
  });

  test("refuses what is not a Uint8Array, and names a missing WebCrypto", async () => {
    await expect(
      sha512(new ArrayBuffer(3) as unknown as Uint8Array),
    ).rejects.toThrow("SHA-512 input must be a Uint8Array");
    const subtle = Object.getOwnPropertyDescriptor(globalThis.crypto, "subtle");
    Object.defineProperty(globalThis.crypto, "subtle", {
      value: undefined,
      configurable: true,
    });
    try {
      await expect(sha512(Uint8Array.of(1))).rejects.toThrow(
        "Web Crypto SHA-512 is unavailable",
      );
    } finally {
      if (subtle) Object.defineProperty(globalThis.crypto, "subtle", subtle);
      else delete (globalThis.crypto as { subtle?: unknown }).subtle;
    }
  });
});
