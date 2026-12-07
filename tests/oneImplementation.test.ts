// One implementation of each byte and hash helper per dependency boundary
// (docs/layers.md). Every package that depends on @p2party/crypto takes its
// SHA-512, byte writer and reader, random bytes, join and constant-time
// comparison from there; the wallet, which does not, has one of each in
// packages/wallet/src/bytes.mjs. A copy that must stay names its reason
// here, and the CHANGELOG says the same.
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = join(import.meta.dir, "..");
const PACKAGES = join(ROOT, "packages");

/** Each source file of packages/<name>/src, outside vendored code, with
 * its comments removed. */
const sources = readdirSync(PACKAGES).flatMap((name) =>
  readdirSync(join(PACKAGES, name, "src"), { recursive: true })
    .map(String)
    .filter((file) => /\.(?:ts|mjs)$/u.test(file) && !file.includes("vendor/"))
    .filter((file) => !file.endsWith(".d.ts"))
    .map((file) => {
      const path = join(PACKAGES, name, "src", file);
      const text = readFileSync(path, "utf8")
        .replace(/\/\*[\s\S]*?\*\//gu, "")
        .replace(/^\s*\/\/.*$/gmu, "");
      return { file: relative(ROOT, path), text };
    }),
);
const definedIn = (pattern: RegExp) =>
  sources
    .filter(({ text }) => pattern.test(text))
    .map(({ file }) => file)
    .sort();

describe("one implementation of each helper", () => {
  test("SHA-512", () => {
    expect(definedIn(/\.digest\(\s*["']SHA-512["']/u)).toEqual([
      "packages/crypto/src/webCryptoSha512.ts",
      // Its search runs from its own source text in a worker of its own,
      // so it can call nothing outside itself.
      "packages/net/src/admissionWork.ts",
      "packages/wallet/src/bytes.mjs",
    ]);
  });

  test("the big-endian byte writer and reader", () => {
    expect(definedIn(/class\s+\w*Byte(?:Writer|Reader)\b/u)).toEqual([
      "packages/crypto/src/byteCodec.ts",
    ]);
  });

  test("random bytes", () => {
    expect(
      definedIn(
        /(?:function\s+randomBytes\s*\(|const\s+randomBytes\s*=\s*(?:async\s*)?\()/u,
      ),
    ).toEqual(["packages/crypto/src/random.ts"]);
    // A fresh array of random bytes is randomBytes of @p2party/crypto,
    // which fills any length.
    expect(definedIn(/getRandomValues\(\s*new Uint8Array\b/u)).toEqual([
      // The identity database's worker is bundled whole and imports no
      // other package (scripts/rollupPackage.mjs).
      "packages/session/src/db/ratchetWrap.ts",
      // The wallet does not depend on @p2party/crypto.
      "packages/wallet/src/browser/core.mjs",
      "packages/wallet/src/browser/keys.mjs",
      "packages/wallet/src/browser/receive-kit.mjs",
    ]);
  });

  test("joining byte arrays", () => {
    expect(
      definedIn(
        /(?:function\s+(?:joinBytes|concat\w*)\s*\(|const\s+(?:joinBytes|concat\w*)\s*=\s*(?:async\s*)?\()/u,
      ),
    ).toEqual([
      "packages/crypto/src/uint8array.ts",
      "packages/wallet/src/bytes.mjs",
    ]);
    expect(definedIn(/concatBytes|@noble\/hashes/u)).toEqual([]);
  });

  test("the constant-time comparison", () => {
    expect(definedIn(/difference\s*\|=/u)).toEqual([
      "packages/crypto/src/uint8array.ts",
      // The identity database's worker is bundled whole and imports no
      // other package (scripts/rollupPackage.mjs).
      "packages/session/src/db/db.worker.ts",
      "packages/wallet/src/bytes.mjs",
    ]);
  });
});
