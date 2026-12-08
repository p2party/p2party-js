import { expect, test, spyOn } from "bun:test";
import "./support/environment";
import { verifyLookupDirectory } from "../src/roomLookup";
import descriptor from "../../net/tests/fixtures/server-descriptor-v1.json";
import {
  ed25519PrivateKey,
  publicSigningBytes,
  roomSign,
  roomVerify,
  signingSeed,
} from "../src/ed25519Seed";
import {
  newDoorSigningKey,
  exportDoorKey,
  importDoorKey,
  signDoor,
  verifyDoor,
} from "../src/doorSignaling";

// Model the native API failing for precisely the missing curve. The browser
// still provides its random generator, AES, HKDF and the other room operations.
test("native and WASM Ed25519 verify the same room and door signatures", async () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const bytes = new TextEncoder().encode("room interoperability");
  const native = await ed25519PrivateKey(seed, true);
  const pub = await publicSigningBytes(native);
  const sig = await roomSign(native, bytes);
  const missing = spyOn(crypto.subtle, "importKey").mockRejectedValue(
    new DOMException("Unavailable", "NotSupportedError"),
  );
  try {
    const wasm = await ed25519PrivateKey(seed);
    expect(await roomSign(wasm, bytes)).toEqual(sig);
    expect(await roomVerify(pub, sig, bytes)).toBe(true);
    expect(await roomVerify(pub, sig, new Uint8Array([0]))).toBe(false);
    await expect(signingSeed(wasm)).rejects.toThrow();
    const key = await newDoorSigningKey();
    const encoded = key.publicKey.toBase64({
      alphabet: "base64url",
      omitPadding: true,
    });
    const copied = await importDoorKey(encoded, await exportDoorKey(key));
    const proof = await signDoor(copied, bytes);
    expect(await verifyDoor(encoded, bytes, proof)).toBe(true);
    await expect(
      importDoorKey(
        pub.toBase64({ alphabet: "base64url", omitPadding: true }),
        await exportDoorKey(key),
      ),
    ).rejects.toThrow();
    missing.mockRestore();
    expect(await verifyDoor(encoded, bytes, proof)).toBe(true);
  } finally {
    missing.mockRestore();
  }
});

test("the configured room verifier authenticates an operator without native Ed25519", async () => {
  const missing = spyOn(crypto.subtle, "importKey").mockRejectedValue(
    new DOMException("Unavailable", "NotSupportedError"),
  );
  try {
    const read = (record: unknown) =>
      verifyLookupDirectory(
        [{ origin: descriptor.origin, descriptor: record }],
        descriptor.issuedAt,
      );
    expect((await read(descriptor))[0]?.signature).toBe(descriptor.signature);
    expect(await read({ ...descriptor, peers: [] })).toEqual([]);
  } finally {
    missing.mockRestore();
  }
});
