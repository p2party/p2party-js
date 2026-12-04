/** Native suite numbers and canonical byte widths from the p2party native signer. */
export const contactSuites = Object.freeze({
  "ML-DSA-65": Object.freeze({
    id: 1,
    seed: 32,
    publicKey: 1952,
    signature: 3309,
  }),
  "SLH-DSA-SHA2-192s": Object.freeze({
    id: 2,
    seed: 72,
    publicKey: 48,
    signature: 16224,
  }),
});
export type ContactPqSuite = keyof typeof contactSuites;
export function isContactPqSuite(name: unknown): name is ContactPqSuite {
  return typeof name === "string" && Object.hasOwn(contactSuites, name);
}
export interface ContactCredential {
  readonly suite: ContactPqSuite;
  /** Version 2 SHA-512 commitment to the suite and its complete public signing key. */
  readonly fingerprint: string;
}
export interface ContactSigningKey extends ContactCredential {
  /** Secret material. The owner wipes it on replacement, failure or lock. */
  readonly seed: Uint8Array;
}
export interface ContactSignatureProvider {
  openNativeKey(
    suite: number,
    seed: Uint8Array,
  ): {
    readonly publicKey: Uint8Array;
    sign(digest: Uint8Array, context: Uint8Array): Uint8Array;
    lock(): void;
  };
  verifyNativeSignature(
    suite: number,
    signature: Uint8Array,
    digest: Uint8Array,
    publicKey: Uint8Array,
    context: Uint8Array,
  ): boolean;
}
export interface SessionContactAuthentication {
  readonly local?: ContactSigningKey;
  /** Must be pinned or accepted through the application's authenticated invitation. */
  readonly peer?: ContactCredential;
  readonly provider: ContactSignatureProvider;
}
export function requireContactCredential(value: ContactCredential): void {
  if (
    !value ||
    !isContactPqSuite(value.suite) ||
    typeof value.fingerprint !== "string" ||
    !/^[0-9a-f]{128}$/.test(value.fingerprint)
  )
    throw new Error("Invalid signing suite or contact fingerprint");
}

/** Distinct wire namespaces prevent a compact routing key from authorizing a
 * fingerprint that was pinned under a post-quantum signing suite. */
export function signingIdentityId(key: string | ContactCredential): string {
  if (typeof key === "string") {
    if (!/^[0-9a-f]{64}$/.test(key))
      throw new Error("Invalid Ed25519 public key");
    return key;
  }
  requireContactCredential(key);
  return (
    contactSuites[key.suite].id.toString(16).padStart(2, "0") + key.fingerprint
  );
}
export function readSigningIdentityId(
  value: unknown,
): { publicKey: string; credential?: ContactCredential } | undefined {
  if (typeof value !== "string") return undefined;
  if (/^[0-9a-f]{64}$/.test(value)) return { publicKey: value };
  if (!/^[0-9a-f]{130}$/.test(value)) return undefined;
  const code = Number.parseInt(value.slice(0, 2), 16);
  for (const [suite, profile] of Object.entries(contactSuites)) {
    if (profile.id === code && isContactPqSuite(suite))
      return {
        publicKey: value.slice(2),
        credential: { suite, fingerprint: value.slice(2) },
      };
  }
  return undefined;
}
export function contactProofBytes(suite: ContactPqSuite): number {
  const size = contactSuites[suite];
  return 1 + size.publicKey + size.signature;
}
export function isContactProofHex(value: unknown): value is string {
  if (typeof value !== "string") return false;
  return (
    Object.values(contactSuites).some(
      (profile) =>
        value.length === 2 * (1 + profile.publicKey + profile.signature) &&
        value.startsWith(profile.id.toString(16).padStart(2, "0")),
    ) && /^[0-9a-f]+$/.test(value)
  );
}

export type IdentitySigningSuite = "Ed25519" | ContactPqSuite;

let allowedSigningSuites: ReadonlySet<IdentitySigningSuite> | undefined;

/** Apply an application policy to subsequent authentication attempts. An empty set suspends authentication. */
export function setAllowedIdentitySigningSuites(
  suites: readonly IdentitySigningSuite[],
): void {
  if (
    !Array.isArray(suites) ||
    !suites.every((suite) => suite === "Ed25519" || isContactPqSuite(suite))
  )
    throw new Error("Unknown identity signing suite");
  allowedSigningSuites = new Set(suites);
}

export function defaultSigningSuite(): IdentitySigningSuite {
  if (!allowedSigningSuites) return "Ed25519";
  const first = allowedSigningSuites.values().next();
  if (first.done)
    throw new Error("The application has disabled all signing identities");
  return first.value;
}

export function requireAllowedSigningSuite(suite: IdentitySigningSuite): void {
  if (allowedSigningSuites && !allowedSigningSuites.has(suite))
    throw new Error(
      `The application has disabled the ${suite} signing identity`,
    );
}

export function signingSecretBytes(id: Uint8Array): number | undefined {
  if (id.length === 32) return 64;
  if (id.length === 65)
    return Object.values(contactSuites).find((suite) => suite.id === id[0])
      ?.seed;
  return undefined;
}

export function isSigningKeyPairHex(id: string, secret: string): boolean {
  const identity = readSigningIdentityId(id);
  if (!identity || typeof secret !== "string") return false;
  const bytes = identity.credential
    ? contactSuites[identity.credential.suite].seed
    : 64;
  return secret.length === 2 * bytes && /^[0-9a-f]+$/.test(secret);
}

export function isSigningProofHex(proof: unknown): proof is string {
  return (
    typeof proof === "string" &&
    (/^[0-9a-f]{128}$/.test(proof) || isContactProofHex(proof))
  );
}
