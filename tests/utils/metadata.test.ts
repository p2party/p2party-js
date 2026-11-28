import { describe, expect, test } from "bun:test";

import { crypto_hash_sha512_BYTES } from "../../src/cryptography/interfaces";
import { MAX_MESSAGE_SIZE } from "../../src/utils/constants";
import {
  assertMetadataV1,
  deserializeMetadata,
  serializeMetadata,
} from "../../src/utils/metadata";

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

describe("SEC-SDK-6: a received filename cannot disguise itself", () => {
  const received = (name: string): string =>
    deserializeMetadata(serializeMetadata(validMetadata({ name }))).name;

  test("bidirectional overrides and isolates are removed", () => {
    // Shown by a bidi-aware UI as "invoice_exe.pdf"; the extension is .exe.
    expect(received("invoice_\u202efdp.exe")).toBe("invoice_fdp.exe");
    expect(received("a\u2066b\u2067c\u2068d\u2069e\u202af\u202bg")).toBe(
      "abcdefg",
    );
  });

  test("zero-width, C1 control and separator characters are removed", () => {
    expect(received("a\u200bb\u200cc\u200dd\ufeffe")).toBe("abcde");
    expect(received("a\u0085b\u009fc\u0080d")).toBe("abcd");
    expect(received("a\u2028b\u2029c")).toBe("abc");
  });

  test("C0 controls and DEL are still removed and path characters replaced", () => {
    expect(received("a\u0001b\u001fc\u007fd")).toBe("abcd");
    expect(received("../x\\y:z")).toBe(".._x_y_z");
  });

  test("a name of nothing but such characters is empty", () => {
    expect(received("\u202e\u200b\u2028\u0085")).toBe("");
  });

  test("ordinary text survives, other scripts and emoji included", () => {
    expect(received("Καλημέρα 東京 report.pdf")).toBe(
      "Καλημέρα 東京 report.pdf",
    );
    expect(received("party 🎉.png")).toBe("party 🎉.png");
  });
});
