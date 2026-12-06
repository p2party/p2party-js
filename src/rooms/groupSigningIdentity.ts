import {
  generateSessionIdentity,
  generateSessionAgreementKey,
  generateContactSigningKey,
  signingIdentityId,
  readSigningIdentityId,
  type ContactSigningKey,
  type GeneratedSessionIdentity,
  type SessionAgreementKey,
  type SessionContactAuthentication,
} from "../session/session";
import { setAllowedIdentitySigningSuites } from "../session/session";
import {
  enabledSigningAlgorithms,
  requireSigningAlgorithm,
  defaultSigningAlgorithm,
  nativeContactProvider,
  type SigningAlgorithm,
} from "./signing";
import { roomSigningPreference } from "./services";
import { onRoomConfigured } from "./environment";

// The session layer accepts the signing suites the application's policy
// enables: applied now and again after every configureRoom, whichever of
// the two the page runs first.
onRoomConfigured(() =>
  setAllowedIdentitySigningSuites(enabledSigningAlgorithms()),
);
// The application may follow its account's identity, for example.
async function signingPreference(): Promise<SigningAlgorithm> {
  const preference = roomSigningPreference();
  return preference ? preference() : defaultSigningAlgorithm();
}

export type GroupIdentity =
  | GeneratedSessionIdentity
  | (SessionAgreementKey & { contact: ContactSigningKey });
export async function freshGroupIdentity(
  wasmBinary: Uint8Array | ArrayBuffer,
  selected?: SigningAlgorithm,
): Promise<GroupIdentity> {
  const suite = selected ?? (await signingPreference());
  requireSigningAlgorithm(suite);
  if (suite === "Ed25519") return generateSessionIdentity({ wasmBinary });
  const provider = await nativeContactProvider();
  const keys = await generateSessionAgreementKey({ wasmBinary });
  try {
    return {
      ...keys,
      contact: await generateContactSigningKey(suite, provider),
    };
  } catch (error) {
    keys.x25519SecretKey.fill(0);
    throw error;
  }
}
export function groupIdentityId(identity: GroupIdentity): string {
  return signingIdentityId(
    "contact" in identity
      ? identity.contact
      : identity.ed25519PublicKey.toHex(),
  );
}
export function wipeGroupIdentity(identity: GroupIdentity) {
  if ("contact" in identity) identity.contact.seed.fill(0);
  else identity.ed25519SecretKey.fill(0);
  identity.x25519SecretKey.fill(0);
}
export async function groupPeerAuthentication(
  identity: GroupIdentity,
  peerId: string,
) {
  const parsed = readSigningIdentityId(peerId);
  if (!parsed) throw new Error("Invalid group signing identity.");
  const local = "contact" in identity ? identity.contact : undefined;
  const peer = parsed.credential;
  requireSigningAlgorithm(local?.suite ?? "Ed25519");
  requireSigningAlgorithm(peer?.suite ?? "Ed25519");
  const contactAuthentication: SessionContactAuthentication | undefined =
    local || peer
      ? { local, peer, provider: await nativeContactProvider() }
      : undefined;
  return {
    peerIdentityEd25519PublicKey: peer
      ? undefined
      : Uint8Array.fromHex(parsed.publicKey),
    contactAuthentication,
  };
}
