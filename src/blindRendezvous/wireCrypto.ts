import { hmacSha512, sha512 } from "../cryptography/webCryptoSha512";

const utf8 = new TextEncoder();
const rootKeyInfo = utf8.encode("p2party/blind-root-key/v2");
const scheduleSalt = utf8.encode("p2party/blind-key-schedule/v2");

/** Fixed-width commitments in this suite are the first 32 bytes of SHA-512. */
export const sha512Prefix32 = async (input: Uint8Array): Promise<Uint8Array> =>
  (await sha512(input)).slice(0, 32);

export const hmacSha512Prefix32 = async (
  key: Uint8Array,
  message: Uint8Array,
): Promise<Uint8Array> => {
  const full = await hmacSha512(key, message);
  try {
    return full.slice(0, 32);
  } finally {
    full.fill(0);
  }
};

/** Native RFC 5869 extract-and-expand; the 64-byte PRK stays inside WebCrypto. */
async function hkdf(
  salt: Uint8Array,
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(length) || length < 1 || length > 255 * 64)
    throw new RangeError("HKDF output length is out of range");
  const secret = Uint8Array.from(ikm);
  const privateSalt = Uint8Array.from(salt);
  const privateInfo = Uint8Array.from(info);
  try {
    const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, [
      "deriveBits",
    ]);
    return new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-512",
          salt: privateSalt,
          info: privateInfo,
        },
        key,
        length * 8,
      ),
    );
  } finally {
    secret.fill(0);
    privateSalt.fill(0);
    privateInfo.fill(0);
  }
}

/** A 32-byte root key is derived key material, never an abbreviated HKDF PRK. */
export const extractRoomKey = (salt: Uint8Array, ikm: Uint8Array) =>
  hkdf(salt, ikm, rootKeyInfo, 32);

export const deriveRoomKey = (
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
) => hkdf(scheduleSalt, ikm, info, length);
