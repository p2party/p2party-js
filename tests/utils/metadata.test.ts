import { describe, expect, test } from "bun:test";

import { crypto_hash_sha512_BYTES } from "../../src/cryptography/interfaces";
import { MAX_MESSAGE_SIZE } from "../../src/utils/constants";
import { assertMetadataV1, serializeMetadata, deserializeMetadata } from "../../src/utils/metadata";

import type { Metadata } from "../../src/utils/metadata";

const validMetadata = (
  overrides: Partial<Metadata> = {},
): Metadata => ({
  schemaVersion: 1,
  messageType: 1,
  hash: new Uint8Array(crypto_hash_sha512_BYTES),
  totalSize: 1,
  date: new Date(0),
  name: "message",
  chunkStartIndex: 0,
  chunkEndIndex: 1,
  chunkIndex: 0,
  ...overrides,
});

describe("protocol metadata validation", () => {
  test("accepts the v1 boundary profile through the 10 GiB ceiling", () => {
    expect(() =>
      assertMetadataV1(validMetadata({ totalSize: MAX_MESSAGE_SIZE })),
    ).not.toThrow();
  });

  test("rejects unsupported schema and message-type values", () => {
    expect(() =>
      assertMetadataV1(validMetadata({ schemaVersion: 2 })),
    ).toThrow("schema");
    expect(() =>
      assertMetadataV1(validMetadata({ messageType: 0 })),
    ).toThrow("message type");
    expect(() =>
      assertMetadataV1(validMetadata({ messageType: 65 })),
    ).toThrow("message type");
  });

  test("rejects oversized or precision-losing authenticated integers", () => {
    expect(() =>
      assertMetadataV1(
        validMetadata({ totalSize: MAX_MESSAGE_SIZE + 1 }),
      ),
    ).toThrow("total size");
    expect(() =>
      assertMetadataV1(
        validMetadata({ chunkIndex: Number.MAX_SAFE_INTEGER + 1 }),
      ),
    ).toThrow("chunkIndex");
    expect(() =>
      assertMetadataV1(validMetadata({ date: new Date(Number.NaN) })),
    ).toThrow("timestamp");
  });
});

test("the fixed name field retains its original UTF-8 bytes even when a character crosses its boundary", () => {
  const encoder = new TextEncoder();
  const hash = Uint8Array.from({ length: 64 }, (_, i) => i);
  for (const suffix of ["€", "😀", "\ud800", "\0Z"]) {
    for (const count of [252, 253, 254, 255, 256]) {
      const name = "x".repeat(count) + suffix;
      const wire = serializeMetadata(validMetadata({ name, hash }));
      const expected = new Uint8Array(256);
      expected.set(encoder.encode(name).subarray(0, 256));
      expect(wire.subarray(89, 345)).toEqual(expected);
      const carrier = new Uint8Array(wire.length + 13);
      carrier.set(wire, 11);
      const parsed = deserializeMetadata(
        carrier.subarray(11, 11 + wire.length),
      );
      carrier.fill(255);
      expect(parsed.hash).toEqual(hash);
    }
  }
});
