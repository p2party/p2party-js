import { keyPairFromSeed, sign, verify } from "@p2party/crypto";
import { loadSessionCrypto } from "@p2party/session";
import { roomWasmBinary } from "./services";

// The fallback consumes the same integrity-checked module as a room session.
let modulePromise: ReturnType<typeof loadSessionCrypto> | undefined;
function signingModule() {
  return (modulePromise ??= roomWasmBinary()
    .then((wasmBinary) => loadSessionCrypto({ wasmBinary }))
    .catch((cause: unknown) => {
      modulePromise = undefined;
      throw cause;
    }));
}
function unsupported(cause: unknown) {
  return cause instanceof DOMException && cause.name === "NotSupportedError";
}

class WasmSigningKey {
  readonly #secret: Uint8Array;
  constructor(
    secret: Uint8Array,
    readonly extractable: boolean,
  ) {
    this.#secret = secret;
  }
  async sign(message: Uint8Array) {
    return Uint8Array.from(
      await sign(message, this.#secret, await signingModule()),
    );
  }
  publicKey() {
    return this.#secret.slice(32);
  }
  seed() {
    if (!this.extractable)
      throw new DOMException("Key is not extractable", "InvalidAccessError");
    return this.#secret.slice(0, 32);
  }
}
export type RoomPrivateSigningKey = CryptoKey | WasmSigningKey;

export async function roomSign(
  key: RoomPrivateSigningKey,
  message: Uint8Array,
) {
  if (key instanceof WasmSigningKey) return key.sign(message);
  return new Uint8Array(
    await crypto.subtle.sign("Ed25519", key, Uint8Array.from(message)),
  );
}

export async function verifyRoomSignatureInWasm(
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
) {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  return verify(message, signature, publicKey, await signingModule());
}
export async function roomVerify(
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
) {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      Uint8Array.from(publicKey),
      "Ed25519",
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      Uint8Array.from(signature),
      Uint8Array.from(message),
    );
  } catch (cause) {
    if (!unsupported(cause)) throw cause;
    return verifyRoomSignatureInWasm(publicKey, signature, message);
  }
}

export async function publicSigningBytes(key: RoomPrivateSigningKey) {
  if (key instanceof WasmSigningKey) return key.publicKey();
  const { x } = await crypto.subtle.exportKey("jwk", key);
  if (!x) throw Error("Missing Ed25519 public key.");
  return Uint8Array.fromBase64(x, { alphabet: "base64url" });
}

export async function signingSeed(key: RoomPrivateSigningKey) {
  if (key instanceof WasmSigningKey) {
    const seed = key.seed();
    try {
      return seed.toBase64({ alphabet: "base64url", omitPadding: true });
    } finally {
      seed.fill(0);
    }
  }
  const { d } = await crypto.subtle.exportKey("jwk", key);
  if (!d) throw Error("Missing Ed25519 seed.");
  return d;
}

/**
 * An Ed25519 private key from its 32-byte seed, as a WebCrypto key.
 * RFC 8410, section 10.3: the PKCS#8 PrivateKeyInfo that holds the seed.
 */
const PKCS8_PREFIX = [48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];

export async function ed25519PrivateKey(
  seed: Uint8Array,
  extractable = false,
): Promise<RoomPrivateSigningKey> {
  if (seed.length !== 32) throw Error("An Ed25519 seed is 32 bytes.");
  const der = new Uint8Array(PKCS8_PREFIX.length + 32);
  der.set(PKCS8_PREFIX);
  der.set(seed, PKCS8_PREFIX.length);
  try {
    return await crypto.subtle.importKey("pkcs8", der, "Ed25519", extractable, [
      "sign",
    ]);
  } catch (cause) {
    if (!unsupported(cause)) throw cause;
    const pair = await keyPairFromSeed(seed, await signingModule());
    return new WasmSigningKey(pair.secretKey, extractable);
  } finally {
    der.fill(0);
  }
}
