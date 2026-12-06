const byteHex = Array.from({ length: 256 }, (_, byte) =>
  byte.toString(16).padStart(2, "0"),
);

/**
 * Turns an array of Uint8Arrays into one Uint8Array.
 */
export function joinBytes(
  ...parts: readonly Uint8Array[]
): Uint8Array<ArrayBuffer> {
  const size = parts.reduce((total, part) => total + part.length, 0);
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return bytes;
}

export const concatUint8Arrays = (parts: Uint8Array[]): Promise<Uint8Array> =>
  new Promise((resolve) => resolve(joinBytes(...parts)));

/**
 * Compares two Uint8Arrays in constant time to prevent timing attacks.
 */
export const uint8ArraysAreEqual = (
  array1: Uint8Array,
  array2: Uint8Array,
): Promise<boolean> => {
  return new Promise((resolve) => {
    const arrLen = array1.length;
    if (arrLen !== array2.length) {
      resolve(false);
      return;
    }

    let diff = 0;
    for (let i = 0; i < arrLen; i++) {
      diff |= array1[i] ^ array2[i];
    }

    resolve(diff === 0);
  });
};

/**
 * Converts Uint8Array to hex string.
 */
export const uint8ArrayToHex = (array: Uint8Array) => {
  if (typeof array.toHex === "function") return array.toHex();
  const out = new Array<string>(array.length);
  for (let i = 0; i < array.length; i++) out[i] = byteHex[array[i]];
  return out.join("");
};

const hexNibble = (c: number) => (c <= 57 ? c - 48 : (c | 32) - 87);

/**
 * Converts hex string to Uint8Array.
 */
export const hexToUint8Array = (hexString: string) => {
  if (hexString.startsWith("0x")) hexString = hexString.slice(2);
  if (hexString.length === 0) throw new Error("No hex characters in string");
  if (hexString.length % 2 !== 0) hexString = "0" + hexString;
  if (typeof Uint8Array.fromHex === "function") {
    try {
      return Uint8Array.fromHex(hexString);
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
  }
  // Preserve the SDK's diagnostic when the native decoder rejects a character.
  const bad = /[^0-9a-f]/i.exec(hexString);
  if (bad) throw new Error(`Found non-hex characters ${bad[0]}`);
  const result = new Uint8Array(hexString.length / 2);
  for (let i = 0; i < result.length; i++) {
    result[i] =
      (hexNibble(hexString.charCodeAt(2 * i)) << 4) |
      hexNibble(hexString.charCodeAt(2 * i + 1));
  }

  return result;
};
