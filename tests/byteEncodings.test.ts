// The byte helpers before and after they became one each: hex and base64
// are the platform's (toHex, fromHex, toBase64, fromBase64), the join and
// the constant-time comparison are @p2party/crypto's, and the one canonical
// base64url reader is @p2party/protocol's. Every vector in
// fixtures/byteEncodingVectors.json was recorded from the helpers these
// replaced (each package's own hex, base64url and equality functions, the
// descriptor's atob decoder and the WASM loader's btoa digest), so each
// test shows the new code gives the old answers, rejections included.
import { describe, expect, test } from "bun:test";

import { bytesEqual, joinBytes } from "@p2party/crypto";
import { BASE64URL, fromBase64Url } from "@p2party/protocol";

import { base64urlNoPadDecode } from "../packages/rendezvous/src/derivations";
import {
  decodePrivateFields,
  encodePrivateFields,
} from "../packages/rooms/src/privateInviteFields";
import vectors from "./fixtures/byteEncodingVectors.json";

type Outcome = string | null | { error: string };
const outcome = (read: () => Uint8Array | undefined): Outcome => {
  try {
    return read()?.toHex() ?? null;
  } catch (error) {
    return { error: (error as Error).message };
  }
};
const accepted = (value: Outcome) => typeof value === "string";

describe("base64url, read in its one canonical spelling", () => {
  test("the rendezvous reader accepts and rejects what it did, with its messages", () => {
    for (const { input, rendezvous } of vectors.base64)
      expect([input, outcome(() => base64urlNoPadDecode(input))]).toEqual([
        input,
        rendezvous as Outcome,
      ]);
  });

  test("protocol's reader takes exactly what the door's reader took", () => {
    for (const { input, rooms } of vectors.base64) {
      const now = outcome(() => fromBase64Url(input));
      expect([input, accepted(now)]).toEqual([input, accepted(rooms)]);
      if (accepted(now)) expect(now).toBe(rooms as string);
    }
  });

  test("a descriptor field decodes as the atob decoder did", () => {
    // serverDescriptor.ts: a string that is not empty, read canonically, of
    // the field's length.
    const decode = (value: string, length: number) => {
      if (value === "") return null;
      try {
        const bytes = fromBase64Url(value);
        return bytes.length === length ? bytes.toHex() : null;
      } catch {
        return null;
      }
    };
    for (const { input, descriptorLength, descriptor } of vectors.base64)
      expect([input, decode(input, descriptorLength)]).toEqual([
        input,
        descriptor,
      ]);
  });

  test("the platform writes what each package's encoder wrote", () => {
    for (const { bytes, base64url, pass, hex } of vectors.encodings) {
      const value = Uint8Array.fromHex(bytes);
      expect(value.toBase64(BASE64URL)).toBe(base64url);
      expect(value.toBase64(BASE64URL)).toBe(pass);
      expect(value.toHex()).toBe(hex);
    }
  });

  test("private invitation fields keep their codes, Latin-1 bytes included", () => {
    for (const { fields, code } of vectors.privateFields) {
      expect(encodePrivateFields("p.", fields)).toBe(code);
      expect(decodePrivateFields(code, "p.", 1000)).toEqual(fields);
    }
    for (const { input, ...was } of vectors.privateCodes) {
      let now: { fields: unknown[] } | { error: string };
      try {
        now = { fields: decodePrivateFields(input, "p.", 100) };
      } catch (error) {
        now = { error: (error as Error).message };
      }
      expect([input, now]).toEqual([input, was]);
    }
  });

  test("the WASM pin is written as the loader wrote it", async () => {
    for (const { bytes, integrity } of vectors.integrity) {
      const digest = new Uint8Array(
        await crypto.subtle.digest("SHA-512", Uint8Array.fromHex(bytes)),
      );
      expect(`sha512-${digest.toBase64()}`).toBe(integrity);
    }
  });
});

describe("hex, by the platform", () => {
  test("well-formed hex decodes to what the SDK's decoder gave", () => {
    // The callers pass lowercase hex of whole bytes; the old decoder's
    // extras (a 0x prefix, an odd leading nibble) have no caller left.
    const wellFormed = vectors.hexDecode.filter(({ input }) =>
      /^(?:[0-9a-f]{2})+$/u.test(input),
    );
    expect(wellFormed.length).toBeGreaterThan(10);
    for (const { input, crypto: was } of wellFormed)
      expect(Uint8Array.fromHex(input).toHex()).toBe(was as string);
  });

  test("the platform rejects what is not hex", () => {
    for (const input of ["zz", "0g", "abc", "aa:bb"])
      expect(() => Uint8Array.fromHex(input)).toThrow(SyntaxError);
  });
});

describe("@p2party/crypto's join and comparison", () => {
  test("joinBytes joins as before and refuses what is not bytes", () => {
    for (const { parts, joined } of vectors.joins)
      expect(
        joinBytes(...parts.map((part) => Uint8Array.fromHex(part))).toHex(),
      ).toBe(joined);
    expect(() => joinBytes([1, 2] as unknown as Uint8Array)).toThrow(TypeError);
  });

  test("bytesEqual answers as before, views and lengths included", () => {
    for (const { left, right, equal } of vectors.equality)
      expect(
        bytesEqual(Uint8Array.fromHex(left), Uint8Array.fromHex(right)),
      ).toBe(equal);
    const bytes = Uint8Array.from({ length: 40 }, (_, i) => i);
    expect(bytesEqual(bytes.subarray(4, 20), bytes.slice(4, 20))).toBe(true);
    expect(bytesEqual(bytes.subarray(4, 20), bytes.subarray(5, 21))).toBe(
      false,
    );
  });
});
