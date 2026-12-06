/**
 * The byte helpers the platform lacks, one of each for every package. Hex
 * and base64 are the platform's own: `Uint8Array.prototype.toHex`,
 * `Uint8Array.fromHex`, `toBase64` and `Uint8Array.fromBase64`.
 */

/** The parts, in order, in one new array. A part that is not a Uint8Array
 * throws a TypeError. */
export function joinBytes(
  ...parts: readonly Uint8Array[]
): Uint8Array<ArrayBuffer> {
  let size = 0;
  for (const part of parts) {
    if (!(part instanceof Uint8Array))
      throw new TypeError("joinBytes: every part must be a Uint8Array.");
    size += part.length;
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return bytes;
}

/**
 * Whether two byte arrays hold the same bytes, in a time that depends on
 * their length only: every byte is compared, whatever the first difference.
 * Arrays of different lengths are unequal at once.
 */
export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++)
    difference |= left[index]! ^ right[index]!;
  return difference === 0;
}
