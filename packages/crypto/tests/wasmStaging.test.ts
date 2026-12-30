import { expect, test } from "bun:test";
import { keyPairFromSeed, sign, verify } from "../src/ed25519";
import { verifyMerkleProof } from "../src/merkle";
import { loadTestModule } from "../src/testModule";

test("rejects malformed fixed-width inputs before allocating staging buffers", async () => {
  const wasm = await loadTestModule();
  const allocate = wasm._malloc;
  let allocations = 0;
  wasm._malloc = (size) => {
    allocations++;
    return allocate(size);
  };
  const msg = new Uint8Array();
  const pk = new Uint8Array(32);
  const sig = new Uint8Array(64);
  for (const delta of [-1, 1]) {
    const key = new Uint8Array(32 + delta);
    const value = new Uint8Array(64 + delta);
    await expect(keyPairFromSeed(key, wasm)).rejects.toThrow("seed");
    await expect(verify(msg, value, pk, wasm)).rejects.toThrow("signature");
    await expect(verify(msg, sig, key, wasm)).rejects.toThrow("public key");
    await expect(verifyMerkleProof(msg, value, msg, wasm)).rejects.toThrow(
      "root",
    );
  }
  expect(allocations).toBe(0);
});

test("supports a signed empty message and returns false for a different message", async () => {
  const wasm = await loadTestModule();
  const { publicKey, secretKey } = await keyPairFromSeed(
    new Uint8Array(32),
    wasm,
  );
  const empty = new Uint8Array();
  try {
    const signature = await sign(empty, secretKey, wasm);
    expect(await verify(empty, signature, publicKey, wasm)).toBe(true);
    expect(await verify(Uint8Array.of(1), signature, publicKey, wasm)).toBe(
      false,
    );
  } finally {
    secretKey.fill(0);
  }
});

test("native exceptions release staging buffers and clear both seed and secret", async () => {
  const wasm = await loadTestModule();
  const allocate = wasm._malloc;
  const free = wasm._free;
  const outstanding = new Set<number>();
  const secrets = new Map<number, number>();
  let wiped = 0;
  wasm._malloc = (size) => {
    const ptr = allocate(size);
    outstanding.add(ptr);
    return ptr;
  };
  wasm._free = (ptr) => {
    const size = secrets.get(ptr);
    if (size) {
      if (
        new Uint8Array(wasm.wasmMemory.buffer, ptr, size).every((n) => n === 0)
      )
        wiped++;
      secrets.delete(ptr);
    }
    outstanding.delete(ptr);
    free(ptr);
  };
  const fail = (): never => {
    throw Error("native exception");
  };
  wasm._keypair_from_seed = (_pk, sk, seed) => {
    new Uint8Array(wasm.wasmMemory.buffer, sk, 64).fill(7);
    secrets.set(sk, 64);
    secrets.set(seed, 32);
    return fail();
  };
  const input = new Uint8Array(32).fill(3);
  const fixed = new Uint8Array(64);
  await expect(keyPairFromSeed(input, wasm)).rejects.toThrow(
    "native exception",
  );
  expect(wiped).toBe(2);
  expect(input.every((n) => n === 3)).toBe(true);
  expect(outstanding.size).toBe(0);
  wasm._verify = fail;
  await expect(verify(input, fixed, input, wasm)).rejects.toThrow(
    "native exception",
  );
  expect(outstanding.size).toBe(0);
  wasm._verify_merkle_proof = fail;
  await expect(
    verifyMerkleProof(input, fixed, new Uint8Array(65), wasm),
  ).rejects.toThrow("native exception");
  expect(outstanding.size).toBe(0);
});
