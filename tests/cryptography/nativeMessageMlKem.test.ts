import { expect, test } from "bun:test";
import { selectMessageMlKem } from "../../src/cryptography/nativeMessageMlKem";
import {
  createMlKemBackend,
  ML_KEM_1024_SUITE,
} from "../../src/cryptography/mlkem";
import { loadTestModule } from "../../src/cryptography/testModule";
test("native FIPS 203 and the pinned WASM backend agree in both directions for confirmed messages", async () => {
  const module = await loadTestModule(),
    native = selectMessageMlKem(module),
    wasm = createMlKemBackend(module, ML_KEM_1024_SUITE);
  expect("deriveKeyPair" in native).toBe(false);
  const a = await native.generateKeyPair(),
    b = await wasm.generateKeyPair();
  try {
    expect(a.secretKey.length).toBe(64);
    const copies = await wasm.deriveKeyPair(a.secretKey);
    try {
      expect(copies.publicKey).toEqual(a.publicKey);
    } finally {
      copies.destroy();
    }
    const fromNative = await native.encapsulate(b.publicKey),
      fromWasm = await wasm.encapsulate(a.publicKey);
    const atWasm = await wasm.decapsulate(fromNative.ciphertext, b.secretKey),
      atNative = await native.decapsulate(fromWasm.ciphertext, a.secretKey);
    try {
      expect(atWasm.sharedSecret).toEqual(fromNative.sharedSecret);
      expect(atNative.sharedSecret).toEqual(fromWasm.sharedSecret);
    } finally {
      for (const owned of [fromNative, fromWasm, atWasm, atNative])
        owned.destroy();
    }
  } finally {
    a.destroy();
    b.destroy();
  }
});
