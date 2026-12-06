import { createHash } from "node:crypto";
import {
  contactSuites,
  type ContactSignatureProvider,
} from "../../../src/entries/session";

/**
 * A test double for the application's native ML-DSA and SLH-DSA signer.
 *
 * It is not a signature scheme: anyone holding the public key can produce a
 * valid signature. It keeps what the room protocol relies on: the suite
 * registry's key and signature widths, a public key fixed by the seed, and a
 * signature bound to the key, the context and the digest, so a changed byte
 * fails verification. The site's browser harness and local-stack tests run
 * the real native signer.
 */
const suites = new Map<
  number,
  (typeof contactSuites)[keyof typeof contactSuites]
>(Object.values(contactSuites).map((profile) => [profile.id, profile]));
const expand = (length: number, ...parts: Uint8Array[]) => {
  const out = new Uint8Array(length);
  for (let block = 0, at = 0; at < length; block++) {
    const hash = createHash("sha512").update(Uint8Array.of(block));
    for (const part of parts) hash.update(part);
    const bytes = hash.digest();
    out.set(bytes.subarray(0, Math.min(bytes.length, length - at)), at);
    at += bytes.length;
  }
  return out;
};
const label = (text: string) => new TextEncoder().encode(text);
const profile = (suite: number) => {
  const found = suites.get(suite);
  if (!found) throw new Error("Unknown native signing suite");
  return found;
};
const signature = (
  suite: number,
  publicKey: Uint8Array,
  digest: Uint8Array,
  context: Uint8Array,
) =>
  expand(
    profile(suite).signature,
    label("test-signature"),
    Uint8Array.of(suite, context.length),
    context,
    publicKey,
    digest,
  );

export const testContactProvider: ContactSignatureProvider = {
  openNativeKey(suite, seed) {
    if (seed.length !== profile(suite).seed)
      throw new Error("Wrong native seed length");
    const secret = Uint8Array.from(seed);
    const publicKey = expand(
      profile(suite).publicKey,
      label("test-public-key"),
      Uint8Array.of(suite),
      secret,
    );
    return {
      publicKey,
      sign: (digest, context) => signature(suite, publicKey, digest, context),
      lock: () => secret.fill(0),
    };
  },
  verifyNativeSignature(suite, received, digest, publicKey, context) {
    const expected = signature(suite, publicKey, digest, context);
    return (
      received.length === expected.length &&
      received.every((byte, index) => byte === expected[index])
    );
  },
};
