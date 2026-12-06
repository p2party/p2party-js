// The wallet's byte helpers, one of each. The wallet does not depend on
// @p2party/crypto, whose sha512, joinBytes and bytesEqual the other
// packages use; these are the same, by the platform's own methods.

/**
 * SHA-512 of `bytes`, by the platform's WebCrypto.
 *
 * @param {Uint8Array} bytes
 * @returns {Promise<Uint8Array>}
 */
export const sha512 = async (bytes) =>
  new Uint8Array(await crypto.subtle.digest("SHA-512", bytes));

/**
 * The parts, in order, in one new array.
 *
 * @param {...Uint8Array} parts
 * @returns {Uint8Array}
 */
export function joinBytes(...parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * Whether two byte arrays hold the same bytes, in a time that depends on
 * their length only.
 *
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}
