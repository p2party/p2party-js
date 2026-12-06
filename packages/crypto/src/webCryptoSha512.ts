/**
 * Shared WebCrypto SHA-512, HMAC-SHA-512, and RFC 5869 HKDF-SHA-512.
 *
 * Every public function snapshots caller-owned bytes synchronously. Callers may
 * therefore mutate or transfer their buffers as soon as the function returns
 * its promise without changing the in-flight operation.
 */
import { joinBytes } from "./uint8array";

const HASH_BYTES = 64;
const MAX_HKDF_EXPAND_BYTES = 255 * HASH_BYTES;

const requireUint8Array: (
  value: unknown,
  name: string,
) => asserts value is Uint8Array = (value, name) => {
  if (!(value instanceof Uint8Array))
    throw new TypeError(`${name} must be a Uint8Array`);
};

const snapshot = (value: Uint8Array): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(value);

const requireHkdfExpandLength = (length: number): void => {
  if (
    !Number.isSafeInteger(length) ||
    length < 1 ||
    length > MAX_HKDF_EXPAND_BYTES
  )
    throw new RangeError("HKDF-Expand output length is out of range");
};

/**
 * SHA-512 over a synchronous snapshot of `input`: the one SHA-512 digest of
 * every @p2party package. The snapshot is an ordinary buffer, so `input` may
 * be a view into WebAssembly.Memory, which Chromium refuses to hash, or a
 * buffer the caller changes before the promise settles.
 */
export const sha512 = async (
  input: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> => {
  requireUint8Array(input, "SHA-512 input");
  const subtle = globalThis.crypto?.subtle;
  if (typeof subtle?.digest !== "function")
    throw new Error("Web Crypto SHA-512 is unavailable");
  const privateInput = snapshot(input);
  try {
    return new Uint8Array(await subtle.digest("SHA-512", privateInput));
  } finally {
    privateInput.fill(0);
  }
};

/** HMAC-SHA-512 over synchronous snapshots of `key` and `message`. */
export const hmacSha512 = async (
  key: Uint8Array,
  message: Uint8Array,
): Promise<Uint8Array> => {
  requireUint8Array(key, "HMAC-SHA-512 key");
  requireUint8Array(message, "HMAC-SHA-512 message");
  const privateKey = snapshot(key);
  const privateMessage = snapshot(message);
  // WebCrypto rejects an empty raw HMAC key. RFC 2104 pads both an empty key
  // and a 64-byte all-zero key to the same SHA-512 block, so this preserves the
  // exact empty-key result required by RFC 5869's omitted/empty salt rule.
  const effectiveKey =
    privateKey.length === 0 ? new Uint8Array(HASH_BYTES) : privateKey;

  try {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      effectiveKey,
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"],
    );
    return new Uint8Array(
      await globalThis.crypto.subtle.sign("HMAC", cryptoKey, privateMessage),
    );
  } finally {
    effectiveKey.fill(0);
    privateKey.fill(0);
    privateMessage.fill(0);
  }
};

/** RFC 5869 HKDF-Extract with SHA-512. */
export const hkdfSha512Extract = async (
  salt: Uint8Array,
  ikm: Uint8Array,
): Promise<Uint8Array> => {
  requireUint8Array(salt, "HKDF-Extract salt");
  requireUint8Array(ikm, "HKDF-Extract input key material");
  const privateSalt = snapshot(salt);
  const privateIkm = snapshot(ikm);
  try {
    return await hmacSha512(privateSalt, privateIkm);
  } finally {
    privateSalt.fill(0);
    privateIkm.fill(0);
  }
};

/**
 * RFC 5869 HKDF-Expand with SHA-512.
 *
 * This API requires a standards-conforming PRK of at least 64 bytes and a
 * nonempty output no longer than RFC 5869's 255-block upper bound.
 */
export const hkdfSha512Expand = async (
  prk: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> => {
  // Reject the scalar before touching potentially large caller buffers.
  requireHkdfExpandLength(length);
  requireUint8Array(prk, "HKDF-Expand pseudorandom key");
  requireUint8Array(info, "HKDF-Expand info");
  if (prk.length < HASH_BYTES)
    throw new RangeError(
      `HKDF-Expand pseudorandom key must be at least ${String(HASH_BYTES)} bytes`,
    );
  const privatePrk = snapshot(prk);
  const privateInfo = snapshot(info);

  const output = new Uint8Array(length);
  let previousBlock: Uint8Array = new Uint8Array(0);
  let offset = 0;
  let complete = false;
  try {
    for (let counter = 1; offset < length; counter++) {
      const blockInput = joinBytes(
        previousBlock,
        privateInfo,
        Uint8Array.of(counter),
      );
      const nextBlockPromise = hmacSha512(privatePrk, blockInput);
      blockInput.fill(0);
      const nextBlock = await nextBlockPromise;
      previousBlock.fill(0);
      previousBlock = nextBlock;

      const take = Math.min(previousBlock.length, length - offset);
      output.set(previousBlock.subarray(0, take), offset);
      offset += take;
    }
    complete = true;
    return output;
  } finally {
    if (!complete) output.fill(0);
    privatePrk.fill(0);
    privateInfo.fill(0);
    previousBlock.fill(0);
  }
};
