function base64url(ascii: string): string {
  return btoa(ascii)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
}

export function encodePrivateFields(prefix: string, fields: unknown[]): string {
  // Keep the existing ASCII wire format, including for Unicode operator names.
  const ascii = JSON.stringify(fields).replace(
    /[\u0080-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return prefix + base64url(ascii);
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
    const raw = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
    if (base64url(raw) !== encoded) throw Error();
    const fields: unknown = JSON.parse(raw);
    if (!Array.isArray(fields)) throw Error();
    return fields;
  } catch {
    throw Error("This code could not be read. Copy it again in full.");
  }
}
