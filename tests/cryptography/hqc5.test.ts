import { expect, test } from "bun:test";
import { createHash } from "node:crypto";

import { createHqc5Backend } from "../../src/cryptography/mlkem";
import { loadTestModule } from "../../src/cryptography/testModule";

// Upstream HQC v5.1.0, kats/ref/hqc-5/intermediates_values. The hashes compact
// the complete public key and ciphertext recorded by the independent generator.
const hex = (value: string) => Uint8Array.from(Buffer.from(value, "hex"));
const digest = (value: Uint8Array) =>
  createHash("sha512").update(value).digest("hex");

test("portable HQC-5 WASM reproduces the upstream v5.1.0 intermediate values", async () => {
  const hqc = createHqc5Backend(await loadTestModule());
  const seed = hex(
    "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7",
  );
  const pair = await hqc.deriveKeyPair(seed);
  expect(pair.secretKey).toEqual(seed);
  expect(digest(pair.publicKey)).toBe(
    "b023d5fa95601d406ebb92f9ff14eefcfde2364da546264a8f705069f0ae5919016998ac6a1c313a310e27513211ab26abc7521baca8de68f8b76c6a38e170da",
  );
  const coins = hex(
    "1a9fbcbc8da36dff2abe203296170fdb97c3297f67fcb679ac719c9fd00253b0b2f004f5435f10c4cd451148447afd9b",
  );
  const result = await hqc.encapsulateDeterministically(pair.publicKey, coins);
  expect(digest(result.ciphertext)).toBe(
    "1f1d811f74ad5d0a4521a54c60a7d085ba41485a03392217cad3d3b19b40b659e76f6421d28438e889f6897a7c08ae799d6021b5431cda27af37f160d5af6e91",
  );
  expect(result.sharedSecret).toEqual(
    hex("4702776571dbda461db1aa8a527a297752d6b97d2daaaca7582686b9e8f5a290"),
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
