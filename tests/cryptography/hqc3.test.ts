import { expect, test } from "bun:test";
import { createHash } from "node:crypto";

import { createHqc3Backend } from "../../src/cryptography/mlkem";
import { loadTestModule } from "../../src/cryptography/testModule";

// Upstream HQC v5.1.0, kats/ref/hqc-3/intermediates_values. The hashes compact
// the complete public key and ciphertext recorded by the independent generator.
const hex = (value: string) => Uint8Array.from(Buffer.from(value, "hex"));
const digest = (value: Uint8Array) =>
  createHash("sha512").update(value).digest("hex");

test("portable HQC-3 WASM reproduces the upstream v5.1.0 intermediate values", async () => {
  const hqc = createHqc3Backend(await loadTestModule());
  const seed = hex(
    "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7",
  );
  const pair = await hqc.deriveKeyPair(seed);
  expect(pair.secretKey).toEqual(seed);
  expect(digest(pair.publicKey)).toBe(
    "408996557287726f2bd4f8f8673a33d4e90626edd82f35ef0e37ac9eb19c1d88c237404c1a3cd95eccb5dfeb02c4da2797b36ff55946285ad0047a3f64772635",
  );
  const coins = hex(
    "1a9fbcbc8da36dff2abe203296170fdb97c3297f67fcb679b2f004f5435f10c4cd451148447afd9b",
  );
  const result = await hqc.encapsulateDeterministically(pair.publicKey, coins);
  expect(digest(result.ciphertext)).toBe(
    "e64fa129944b0d7a7de0552ea984485f3736b4b2b1ba22f7e4711eb9afb27b05f70278172d884517102a753aa93855c0f3cd83ed6fe6262a5a554425f6af377c",
  );
  expect(result.sharedSecret).toEqual(
    hex("b7d552a5fe69158bb0ecd82f270afc5b911153871c5a7db4fa55985f1016ecae"),
  );
  const opened = await hqc.decapsulate(result.ciphertext, pair.secretKey);
  expect(opened.sharedSecret).toEqual(result.sharedSecret);
  result.ciphertext[0] ^= 1;
  const rejected = await hqc.decapsulate(result.ciphertext, pair.secretKey);
  expect(rejected.sharedSecret).not.toEqual(result.sharedSecret);
  for (const owned of [opened, rejected, result]) {
    owned.destroy();
    expect(owned.sharedSecret.every((byte) => byte === 0)).toBe(true);
  }
  pair.destroy();
  expect(pair.secretKey.every((byte) => byte === 0)).toBe(true);
});
