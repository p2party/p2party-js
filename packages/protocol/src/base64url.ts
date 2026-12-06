/**
 * Byte fields on the wire are base64url without padding (RFC 4648 section
 * 5), as `Uint8Array.prototype.toBase64(BASE64URL)` writes them. The
 * platform encodes and decodes; a field is read only in its one canonical
 * spelling.
 */
export const BASE64URL = { alphabet: "base64url", omitPadding: true } as const;

/**
 * Read a base64url byte field. The platform decodes; the field must be the
 * canonical spelling of what it decoded: no padding, no whitespace and no
 * stray bits, which `Uint8Array.fromBase64` alone would accept. Anything
 * else throws a `SyntaxError`.
 */
export function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.fromBase64(value, { alphabet: "base64url" });
  if (bytes.toBase64(BASE64URL) !== value)
    throw new SyntaxError("Invalid base64url.");
  return bytes;
}
