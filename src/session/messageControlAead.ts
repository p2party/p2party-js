import { fillRandomBytesInto } from "../crypto/random";
import { concatBytes } from "../crypto/webCryptoSha512";

export const importAes = async (raw: Uint8Array) =>
  crypto.subtle.importKey("raw", Uint8Array.from(raw), "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
export const importMac = async (raw: Uint8Array) =>
  crypto.subtle.importKey(
    "raw",
    Uint8Array.from(raw),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign", "verify"],
  );
export const aesSeal = async (
  key: CryptoKey,
  aad: Uint8Array,
  body: Uint8Array,
) => {
  const iv = new Uint8Array(12);
  fillRandomBytesInto(iv);
  const bytes = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: Uint8Array.from(aad) },
    key,
    Uint8Array.from(body),
  );
  return concatBytes(iv, new Uint8Array(bytes));
};
export const aesOpen = async (
  key: CryptoKey,
  aad: Uint8Array,
  packet: Uint8Array,
) => {
  if (packet.length < 28) throw new Error("invalid encrypted message packet");
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: Uint8Array.from(packet.subarray(0, 12)),
        additionalData: Uint8Array.from(aad),
      },
      key,
      Uint8Array.from(packet.subarray(12)),
    ),
  );
};
