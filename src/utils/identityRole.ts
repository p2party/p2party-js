import { readSigningIdentityId } from "../contactIdentity";

export const CANONICAL_ED25519_IDENTITY_RE = /^[0-9a-f]{64}$/;

export const isCanonicalEd25519Identity = (
  publicKey: unknown,
): publicKey is string =>
  typeof publicKey === "string" &&
  CANONICAL_ED25519_IDENTITY_RE.test(publicKey);

export const assertCanonicalEd25519Identity = (
  publicKey: string,
  label = "Ed25519 identity",
): void => {
  if (!isCanonicalEd25519Identity(publicKey))
    throw new Error(`${label} must be 32-byte lowercase hexadecimal`);
};

/** Role ordering and storage keys use the full, suite-qualified identity. */
export const isSigningIdentityId = (value: unknown): value is string =>
  readSigningIdentityId(value) !== undefined;

export const assertSigningIdentityId = (
  value: string,
  label = "Signing identity",
): void => {
  if (!isSigningIdentityId(value))
    throw new Error(
      `${label} must be a canonical lowercase hexadecimal signing identity`,
    );
};

export const isIdentityInitiator = (
  selfPublicKey: string,
  peerPublicKey: string,
): boolean => {
  assertSigningIdentityId(selfPublicKey, "Self identity");
  assertSigningIdentityId(peerPublicKey, "Peer identity");
  if (selfPublicKey === peerPublicKey)
    throw new Error(
      "Cannot assign a protocol role to the same signing identity",
    );
  return selfPublicKey < peerPublicKey;
};

/**
 * Only the non-opener may accept a remotely-created `main` DataChannel. The
 * designated opener receives `main`; accepting another inbound copy on that
 * side would allow duplicate handshakes to race for one room/peer edge.
 */
export const shouldAcceptIncomingMain = (
  selfPublicKey: string,
  peerPublicKey: string,
): boolean => !isIdentityInitiator(selfPublicKey, peerPublicKey);
