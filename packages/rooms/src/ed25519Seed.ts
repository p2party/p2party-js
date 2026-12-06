/**
 * An Ed25519 private key from its 32-byte seed, as a WebCrypto key.
 * RFC 8410, section 10.3: the PKCS#8 PrivateKeyInfo that holds the seed.
 */
const PKCS8_PREFIX = [48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];

export async function ed25519PrivateKey(
  seed: Uint8Array,
  extractable = false,
): Promise<CryptoKey> {
  if (seed.length !== 32) throw Error("An Ed25519 seed is 32 bytes.");
  const der = new Uint8Array(PKCS8_PREFIX.length + 32);
  der.set(PKCS8_PREFIX);
  der.set(seed, PKCS8_PREFIX.length);
  try {
    return await crypto.subtle.importKey("pkcs8", der, "Ed25519", extractable, [
      "sign",
    ]);
  } finally {
    der.fill(0);
  }
}
