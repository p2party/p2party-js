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

describe("SEC-SDK-6: a joiner survives only where it spells the name", () => {
  const received = (name: string): string =>
    deserializeMetadata(serializeMetadata(validMetadata({ name }))).name;
  const RLO = "\u202e";
  // Persian "mi-khaham" (I want): MEEM, FARSI YEH, ZWNJ, KHAH, WAW, ALEF,
  // HEH, MEEM. The ZWNJ is the half-space between the prefix and the verb.
  const persian = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645";
  // Devanagari KA, VIRAMA, ZWJ, SSA: the half-form conjunct k-ssa.
  const conjunct = "\u0915\u094d\u200d\u0937";
  // Devanagari KA, VIRAMA, ZWNJ, SSA: the explicit-virama form.
  const explicitVirama = "\u0915\u094d\u200c\u0937";
  // MAN, ZWJ, WOMAN, ZWJ, GIRL: one family emoji.
  const family = "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}";
  // WOMAN, MEDIUM SKIN TONE, ZWJ, LAPTOP: one technologist emoji.
  const technologist = "\u{1f469}\u{1f3fd}\u200d\u{1f4bb}";
  // WHITE FLAG, VS16, ZWJ, RAINBOW: one rainbow flag.
  const rainbowFlag = "\u{1f3f3}\ufe0f\u200d\u{1f308}";

  test("a Persian zero-width non-joiner is kept", () => {
    expect(received(`${persian}.txt`)).toBe(`${persian}.txt`);
  });

  test("Devanagari joiners after a virama are kept", () => {
    expect(received(`${conjunct}.pdf`)).toBe(`${conjunct}.pdf`);
    expect(received(`${explicitVirama}.pdf`)).toBe(`${explicitVirama}.pdf`);
  });

  test("an emoji ZWJ sequence stays one sequence", () => {
    const graphemes = (text: string) => [
      ...new Intl.Segmenter("en", { granularity: "grapheme" }).segment(text),
    ];
    for (const emoji of [family, technologist, rainbowFlag]) {
      expect(received(`${emoji}.png`)).toBe(`${emoji}.png`);
      expect(graphemes(received(emoji))).toHaveLength(1);
    }
  });

  test("a joiner between Latin, Greek or Cyrillic letters is removed", () => {
    expect(received("inv\u200doice.pdf")).toBe("invoice.pdf");
    expect(received("inv\u200coice.pdf")).toBe("invoice.pdf");
    expect(received("\u0391\u200c\u0392")).toBe("\u0391\u0392");
    expect(received("\u0414\u200d\u0416")).toBe("\u0414\u0416");
  });

  test("a joiner after the last full stop is removed, in any script", () => {
    expect(received("file.p\u200ddf")).toBe("file.pdf");
    // A Persian name with a Persian extension: FEH, ALEF, ZWNJ, FARSI YEH,
    // LAM after the stop.
    expect(received("\u0633\u0646\u062f.\u0641\u0627\u200c\u06cc\u0644")).toBe(
      "\u0633\u0646\u062f.\u0641\u0627\u06cc\u0644",
    );
  });

  test("a joiner at either end of a name, or beside another joiner, is removed", () => {
    expect(received(`\u200c${persian}`)).toBe(persian);
    expect(received(`${persian}\u200c`)).toBe(persian);
    expect(received(`\u200d${family}`)).toBe(family);
    expect(received("\u0645\u06cc\u200c\u200c\u062e")).toBe(
      "\u0645\u06cc\u062e",
    );
  });

  test("a zero-width joiner between Arabic letters is removed", () => {
    // UAX #31 allows ZWJ only after a virama; Arabic has none.
    expect(received("\u0647\u200d\u0627")).toBe("\u0647\u0627");
  });

  test("a right-to-left override is still removed from all of them", () => {
    expect(received(`${RLO}${persian}.txt`)).toBe(`${persian}.txt`);
    expect(received(`${conjunct}${RLO}.pdf`)).toBe(`${conjunct}.pdf`);
    expect(received(`${family}${RLO}gnp.exe`)).toBe(`${family}gnp.exe`);
    // A removed override does not make a joiner's neighbour: the joiner is
    // judged on the name without it, between FARSI YEH and KHAH.
    expect(received(`\u0645\u06cc\u200c${RLO}\u062e`)).toBe(
      "\u0645\u06cc\u200c\u062e",
    );
    expect(received(`inv\u200d${RLO}oice.pdf`)).toBe("invoice.pdf");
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
