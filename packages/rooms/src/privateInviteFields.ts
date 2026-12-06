import { BASE64URL, fromBase64Url } from "@p2party/protocol";

const ascii = new TextEncoder();

export function encodePrivateFields(prefix: string, fields: unknown[]): string {
  // Keep the existing ASCII wire format, including for Unicode operator names.
  const text = JSON.stringify(fields).replace(
    /[\u0080-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return prefix + ascii.encode(text).toBase64(BASE64URL);
}

export function decodePrivateFields(
  input: string,
  prefix: string,
  maxLength: number,
): unknown[] {
  if (
    input.length <= prefix.length ||
    input.length > prefix.length + maxLength ||
    !input.startsWith(prefix)
  )
    throw Error("Paste the complete code for this step.");
  const encoded = input.slice(prefix.length);
  try {
    if (!/^[A-Za-z0-9_-]+$/u.test(encoded)) throw Error();
    // One character per byte, as the code was written: a byte above 127,
    // which no code this page writes holds, reads as its Latin-1 character.
    const raw = Array.from(fromBase64Url(encoded), (byte) =>
      String.fromCharCode(byte),
    ).join("");
    const fields: unknown = JSON.parse(raw);
    if (!Array.isArray(fields)) throw Error();
    return fields;
  } catch {
    throw Error("This code could not be read. Copy it again in full.");
  }
}
