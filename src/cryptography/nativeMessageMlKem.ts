import {
  createMlKemBackend,
  ML_KEM_1024_SUITE,
  makeKeyPair,
  makeEncapsulation,
  makeDecapsulation,
} from "./mlkem";
import type { LibCrypto } from "./libcrypto";

const algorithm = "ML-KEM-1024";
interface KemSubtle {
  generateKey(
    algorithm: string,
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKeyPair>;
  importKey(
    format: string,
    data: ArrayBuffer,
    algorithm: string,
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
  exportKey(format: string, key: CryptoKey): Promise<ArrayBuffer>;
  encapsulateBits(
    algorithm: string,
    key: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(
    algorithm: string,
    key: CryptoKey,
    ct: ArrayBuffer,
  ): Promise<ArrayBuffer>;
  constructor: { supports?: (operation: string, algorithm: string) => boolean };
}
/** The ephemeral confirmed channel never serializes a KEM key. Native and
 * pinned WASM peers exchange identical FIPS 203 public keys and ciphertexts. */
export function selectMessageMlKem(module: LibCrypto) {
  const subtle = crypto.subtle as unknown as KemSubtle;
  if (
    typeof subtle.encapsulateBits !== "function" ||
    typeof subtle.decapsulateBits !== "function" ||
    !subtle.constructor.supports?.("encapsulateBits", algorithm) ||
    !subtle.constructor.supports?.("decapsulateBits", algorithm)
  )
    return createMlKemBackend(module, ML_KEM_1024_SUITE);
  return {
    suite: ML_KEM_1024_SUITE,
    async generateKeyPair() {
      const pair = await subtle.generateKey(algorithm, true, [
        "encapsulateBits",
        "decapsulateBits",
      ]);
      const [pub, seed] = await Promise.all([
        subtle.exportKey("raw-public", pair.publicKey),
        subtle.exportKey("raw-seed", pair.privateKey),
      ]);
      return makeKeyPair(new Uint8Array(pub), new Uint8Array(seed));
    },
    async encapsulate(pub: Uint8Array) {
      const imported = await subtle.importKey(
        "raw-public",
        Uint8Array.from(pub).buffer,
        algorithm,
        false,
        ["encapsulateBits"],
      );
      const { ciphertext, sharedKey } = await subtle.encapsulateBits(
        algorithm,
        imported,
      );
      return makeEncapsulation(
        new Uint8Array(ciphertext),
        new Uint8Array(sharedKey),
      );
    },
    async decapsulate(ct: Uint8Array, privateSeed: Uint8Array) {
      const pk = Uint8Array.from(privateSeed),
        wire = Uint8Array.from(ct);
      try {
        const key = await subtle.importKey(
          "raw-seed",
          pk.buffer,
          algorithm,
          false,
          ["decapsulateBits"],
        );
        return makeDecapsulation(
          new Uint8Array(
            await subtle.decapsulateBits(algorithm, key, wire.buffer),
          ),
        );
      } finally {
        pk.fill(0);
      }
    },
  };
}
