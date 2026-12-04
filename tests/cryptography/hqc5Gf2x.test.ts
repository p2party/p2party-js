import { describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createHqc5Backend } from "../../src/cryptography/mlkem";
import { loadTestModule } from "../../src/cryptography/testModule";

// src/cryptography/hqc5_gf2x.c replaces upstream src/ref/gf2x.c in the shipped
// module. These tests hold it to the reference: operand by operand when a C
// compiler is present, and end to end through the shipped WASM always.

const root = fileURLToPath(new URL("../..", import.meta.url));
const vendor = path.join(root, "src", "cryptography", "vendor", "hqc");
const replacement = path.join(root, "src", "cryptography", "hqc5_gf2x.c");
const driver = path.join(
  root,
  "tests",
  "cryptography",
  "hqc5Gf2xDifferential.c",
);
const hasTool = (command: string) =>
  spawnSync(command, ["--version"], { stdio: "ignore" }).status === 0;
// CI installs both toolchains; there a missing compiler is a failure, not a skip.
const inCi = process.env.CI === "true";
const nativeCompiler = hasTool("cc");
const emcc = hasTool("emcc");

// The same staged copy emscripten.js builds from: upstream's BITMASK shifts a
// 32-bit unsigned long on wasm32, so the copy gets UINT64_C(1).
const stage = () => {
  const dir = mkdtempSync(path.join(tmpdir(), "p2party-hqc-gf2x-"));
  const hqc = path.join(dir, "hqc");
  cpSync(vendor, hqc, { recursive: true });
  const parameters = path.join(hqc, "src", "ref", "hqc-5", "parameters.h");
  const source = readFileSync(parameters, "utf8");
  const nativeMask = "((1UL << (a % size)) - 1)";
  expect(source.split(nativeMask)).toHaveLength(2);
  writeFileSync(
    parameters,
    source.replace(nativeMask, "((UINT64_C(1) << (a % size)) - 1)"),
  );
  const includes = [
    "src/common",
    "src/common/hqc-5",
    "src/ref",
    "src/ref/hqc-5",
  ].map((name) => `-I${path.join(hqc, name)}`);
  return {
    dir,
    includes,
    reference: path.join(hqc, "src", "ref", "gf2x.c"),
    memset: path.join(hqc, "src", "common", "crypto_memset.c"),
  };
};

describe("HQC-5 gf2x replacement", () => {
  test.skipIf(!nativeCompiler && !inCi)(
    "matches upstream vect_mul natively under ASan and UBSan",
    () => {
      const { dir, includes, reference, memset } = stage();
      try {
        const binary = path.join(dir, "differential");
        execFileSync("cc", [
          "-O1",
          "-g",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=undefined",
          ...includes,
          "-c",
          reference,
          "-Dvect_mul=vect_mul_ref",
          "-o",
          path.join(dir, "reference.o"),
        ]);
        execFileSync("cc", [
          "-O1",
          "-g",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=undefined",
          ...includes,
          driver,
          replacement,
          memset,
          path.join(dir, "reference.o"),
          "-o",
          binary,
        ]);
        const mismatches = execFileSync(binary, ["320", "20261204"], {
          encoding: "utf8",
        });
        expect(mismatches.trim()).toBe("0");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    120_000,
  );

  test.skipIf(!emcc && !inCi)(
    "matches upstream vect_mul compiled to WebAssembly",
    async () => {
      const { dir, includes, reference, memset } = stage();
      try {
        const wasm = path.join(dir, "differential.wasm");
        execFileSync("emcc", [
          "-O3",
          ...includes,
          "-Dvect_mul=vect_mul_ref",
          "-c",
          reference,
          "-o",
          path.join(dir, "reference.o"),
        ]);
        execFileSync("emcc", [
          "-O3",
          ...includes,
          "--no-entry",
          "-sEXPORTED_FUNCTIONS=_run",
          "-sSTACK_SIZE=512kb",
          "-sINITIAL_MEMORY=4mb",
          driver,
          replacement,
          memset,
          path.join(dir, "reference.o"),
          "-o",
          wasm,
        ]);
        const { instance } = await WebAssembly.instantiate(
          readFileSync(wasm),
          {},
        );
        const exports = instance.exports as {
          _initialize?: () => void;
          run: (iterations: number, seed: number) => number;
        };
        exports._initialize?.();
        expect(exports.run(240, 20261204)).toBe(0);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    120_000,
  );

  // The digest below was produced by the 0.22.0 module, built from upstream's
  // ref/gf2x.c. Sixteen derived key pairs, encapsulations, decapsulations and
  // implicit rejections must reproduce it byte for byte.
  test("the shipped WASM reproduces a KEM chain from the reference build", async () => {
    const hqc = createHqc5Backend(await loadTestModule());
    const sha = (algorithm: string, ...parts: Uint8Array[]) => {
      const hash = createHash(algorithm);
      for (const part of parts) hash.update(part);
      return new Uint8Array(hash.digest());
    };
    const transcript = createHash("sha512");
    let seed = sha("sha256", new TextEncoder().encode("p2party hqc5 chain"));
    for (let round = 0; round < 16; round++) {
      const pair = await hqc.deriveKeyPair(seed);
      const coins = sha("sha512", seed).subarray(0, 48);
      const sealed = await hqc.encapsulateDeterministically(
        pair.publicKey,
        coins,
      );
      const opened = await hqc.decapsulate(sealed.ciphertext, pair.secretKey);
      expect(opened.sharedSecret).toEqual(sealed.sharedSecret);
      const tampered = Uint8Array.from(sealed.ciphertext);
      tampered[round * 97] ^= 1 << (round % 8);
      const rejected = await hqc.decapsulate(tampered, pair.secretKey);
      expect(rejected.sharedSecret).not.toEqual(sealed.sharedSecret);
      transcript.update(pair.publicKey);
      transcript.update(sealed.ciphertext);
      transcript.update(sealed.sharedSecret);
      transcript.update(rejected.sharedSecret);
      seed = sha("sha256", sealed.sharedSecret);
      for (const owned of [pair, sealed, opened, rejected]) owned.destroy();
    }
    expect(transcript.digest("hex")).toBe(
      "5ea3602bc22b90b0af1e428d0397a68899cbdf66af752d8d46414b6a898dadf0cb07e1fa1e71c7bb7968ad05faf601f6ee476f07626bd81bc7be87b6ced26dd9",
    );
  }, 60_000);
});
