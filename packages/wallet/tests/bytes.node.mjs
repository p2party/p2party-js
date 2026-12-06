// The wallet's one SHA-512, join and constant-time comparison
// (src/bytes.mjs), held to what they replaced: the digest of node:crypto
// and Bun's CryptoHasher, @noble/hashes' concatBytes and the comparison
// keys.mjs had. The old answer is computed here, not recorded.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { concatBytes } from "@noble/hashes/utils.js";
import { bytesEqual, joinBytes, sha512 } from "../src/bytes.mjs";
import { snapshotFingerprint } from "../src/snapshot.mjs";

const lengths = [0, 1, 3, 63, 64, 111, 112, 127, 128, 129, 1000, 70_000];

test("sha512 is SHA-512, of any length", async () => {
  assert.equal(
    (await sha512(new TextEncoder().encode("abc"))).toHex(),
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
  );
  for (const length of lengths) {
    const bytes = new Uint8Array(randomBytes(length));
    assert.equal(
      (await sha512(bytes)).toHex(),
      createHash("sha512").update(bytes).digest("hex"),
    );
  }
});

test("a snapshot's fingerprint is what it was", async () => {
  assert.equal(
    await snapshotFingerprint({
      version: 1,
      chainId: "c",
      genesisHash: "0x00",
      height: "5",
      units: [
        { id: "b", suite: 1, commitment: "x", weight: "2" },
        { id: "a", suite: 2, commitment: "y", weight: "3" },
      ],
    }),
    "88cf44843deee57fd672139a8b8489a875e1fc960a6150ffc847d33ad23f31323bc5ff075c9c5604a9e5106f4e526fe27579d12035134429bd6358bd85f9a230",
  );
});

test("joinBytes joins as concatBytes did", () => {
  for (const count of [0, 1, 2, 5]) {
    const parts = Array.from(
      { length: count },
      (_, i) => new Uint8Array(randomBytes(lengths[i * 2] ?? 7)),
    );
    assert.deepEqual(joinBytes(...parts), concatBytes(...parts));
  }
});

test("bytesEqual compares every byte, and lengths first", () => {
  const a = Uint8Array.of(1, 2, 3);
  assert.equal(bytesEqual(a, Uint8Array.of(1, 2, 3)), true);
  assert.equal(bytesEqual(a, Uint8Array.of(1, 2, 4)), false);
  assert.equal(bytesEqual(a, Uint8Array.of(9, 2, 3)), false);
  assert.equal(bytesEqual(a, Uint8Array.of(1, 2)), false);
  assert.equal(bytesEqual(new Uint8Array(), new Uint8Array()), true);
});
