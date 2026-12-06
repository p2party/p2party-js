// The pinned sources of the WASM build (scripts/cryptoSourcePins.js) still
// match their pins, so a file that was moved or edited fails the check here
// and not first in the WASM build.
import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { join } from "node:path";

type PinOptions = { libsodium?: boolean };
type PinCheck = { description: string; actual: string; expected: string };
const pins = createRequire(import.meta.url)(
  "../../scripts/cryptoSourcePins.js",
) as {
  sourcePinChecks(root: string, options?: PinOptions): PinCheck[];
  assertSourcePins(root: string, options?: PinOptions): void;
};

const ROOT = join(import.meta.dir, "../..");
const hasLibsodium = existsSync(join(ROOT, "libsodium", ".git"));

const mismatches = (root: string, libsodium: boolean) =>
  pins
    .sourcePinChecks(root, { libsodium })
    .filter(({ actual, expected }) => actual !== expected)
    .map(({ description }) => description);

describe("crypto source pins", () => {
  test("every pinned source matches its pin", () => {
    expect(mismatches(ROOT, false)).toEqual([]);
  });

  test.skipIf(!hasLibsodium)(
    "the libsodium checkout has the pinned tree",
    () => {
      expect(mismatches(ROOT, true)).toEqual([]);
    },
  );

  test("a one-byte edit of a pinned file is named", async () => {
    const root = await mkdtemp(join(tmpdir(), "p2party-pins-"));
    try {
      await cp(join(ROOT, "src", "crypto"), join(root, "src", "crypto"), {
        recursive: true,
        filter: (source) => !source.endsWith(".ts"),
      });
      const file = join(root, "src", "crypto", "hqc5_gf2x.c");
      const text = await readFile(file, "utf8");
      await writeFile(file, text.replace("Equivalence.", "Equivalence:"));
      expect(mismatches(root, false)).toEqual(["p2party HQC gf2x replacement"]);
      expect(() => pins.assertSourcePins(root, { libsodium: false })).toThrow(
        "p2party HQC gf2x replacement mismatch",
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
