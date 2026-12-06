// The wallet reads and writes hex, UTF-8 and base64url with the platform's
// own methods. These tests hold them to the helpers they replaced (jose's
// base64url, @noble/hashes' hex and UTF-8). jose stays for JWE and
// @noble/hashes as a devDependency of these tests, so the old answer is
// computed here, not recorded.
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { base64url } from "jose";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { BASE64URL, bytes, HEADER } from "../src/format.mjs";

// format.mjs's bytes() as it was, over jose.
function before(value, min, max) {
  if (
    typeof value !== "string" ||
    value.length > Math.ceil((max * 4) / 3) ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  )
    throw new Error("Invalid encoding");
  const out = base64url.decode(value);
  if (out.length < min || out.length > max || base64url.encode(out) !== value)
    throw new Error("Invalid encoding");
  return out;
}
const outcome = (read) => {
  try {
    return read().toHex();
  } catch {
    return "refused";
  }
};

const ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function* inputs() {
  yield* ["", "A", "AA", "AAA", "AAAA", "AQ", "AR", "AQ==", "A QL_", "+/8"];
  for (let length = 0; length <= 40; length++) {
    const canonical = randomBytes(length).toBase64(BASE64URL);
    yield canonical;
    if (canonical.length === 0) continue;
    // Every other last character: canonical or stray bits, as it falls.
    for (const last of ALPHABET) yield canonical.slice(0, -1) + last;
    yield canonical + "A";
    yield canonical + "=";
    yield canonical.slice(1);
  }
}

test("bytes() accepts and refuses exactly what it did over jose", () => {
  let accepted = 0;
  let refused = 0;
  for (const value of inputs())
    for (const [min, max] of [
      [0, 64],
      [1, 32],
      [16, 16],
    ]) {
      const was = outcome(() => before(value, min, max));
      assert.equal(
        outcome(() => bytes(value, min, max)),
        was,
        value,
      );
      if (was === "refused") refused++;
      else accepted++;
    }
  assert.ok(accepted > 100 && refused > 1000, `${accepted} / ${refused}`);
});

test("the platform writes base64url, hex and UTF-8 as jose and noble did", () => {
  for (let length = 0; length <= 70; length++) {
    const data = randomBytes(length);
    const view = new Uint8Array(data.buffer, data.byteOffset, data.length);
    assert.equal(view.toBase64(BASE64URL), base64url.encode(view));
    assert.equal(view.toHex(), bytesToHex(view));
    assert.deepEqual(
      Uint8Array.fromHex(view.toHex()),
      hexToBytes(view.toHex()),
    );
  }
  for (const text of ["", "p2party", "é ✓ 🦊", JSON.stringify(HEADER)])
    assert.deepEqual(new TextEncoder().encode(text), utf8ToBytes(text));
});
