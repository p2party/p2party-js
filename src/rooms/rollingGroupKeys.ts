import { isSigningProofHex } from "../session/session";
import {
  readSigningIdentityId,
  signingIdentityId,
  signContactDigest,
  verifyContactDigest,
  type ContactSigningKey,
} from "../session/session";
import { nativeContactProvider, requireSigningAlgorithm } from "./signing";
import type { GeneratedSessionIdentity } from "../session/session";
import { hex, unhex } from "./volunteerChannels";
import { ROLLING_VERSION } from "./rollingGroupProtocol";
import { ed25519PrivateKey } from "./ed25519Seed";

export type RollingSigner = {
  readonly identity: string;
  sign(bytes: Uint8Array): Promise<string>;
};

const domain = "p2party/rolling-membership/v" + ROLLING_VERSION;
const text = new TextEncoder();
export const isGroupIdentity = (value: unknown): value is string =>
  !!readSigningIdentityId(value);
export const isSignature = isSigningProofHex;

// Protocol inputs consist only of ordered arrays, normalized strings and safe
// integers. No object-key order enters any signature or digest.
export function rollingBytes(purpose: string, fields: unknown[]) {
  return text.encode(JSON.stringify([domain, purpose, ...fields]));
}
export async function rollingHash(purpose: string, fields: unknown[]) {
  return hex(
    new Uint8Array(
      await crypto.subtle.digest("SHA-512", rollingBytes(purpose, fields)),
    ),
  );
}

export async function verifyRollingSignature(
  identity: string,
  bytes: Uint8Array<ArrayBuffer>,
  signature: string,
) {
  const credential = readSigningIdentityId(identity);
  if (!credential || !isSigningProofHex(signature))
    throw Error("Invalid membership signing fields.");
  requireSigningAlgorithm(credential.credential?.suite ?? "Ed25519");
  if (credential.credential) {
    await verifyContactDigest(
      "group",
      unhex(signature),
      credential.credential,
      new Uint8Array(await crypto.subtle.digest("SHA-512", bytes)),
      await nativeContactProvider(),
    );
    return;
  }
  if (signature.length !== 128)
    throw new Error("Invalid Ed25519 membership signature length.");
  const key = await crypto.subtle.importKey(
    "raw",
    unhex(identity),
    "Ed25519",
    false,
    ["verify"],
  );
  if (!(await crypto.subtle.verify("Ed25519", key, unhex(signature), bytes)))
    throw Error("Invalid membership signature.");
}

const nativeSigners = new WeakMap<Uint8Array, Promise<RollingSigner>>();
type Identity = Pick<
  GeneratedSessionIdentity,
  "ed25519SecretKey" | "ed25519PublicKey"
>;

/** Reuse the fresh SDK channel identity in a nonextractable native signing key. */
export function createRollingSigner(
  identity: Identity | { contact: ContactSigningKey },
): Promise<RollingSigner> {
  requireSigningAlgorithm(
    "contact" in identity ? identity.contact.suite : "Ed25519",
  );
  if ("contact" in identity) {
    const key = identity.contact;
    return Promise.resolve({
      identity: signingIdentityId(key),
      sign: async (bytes: Uint8Array) =>
        hex(
          await signContactDigest(
            "group",
            key,
            new Uint8Array(
              await crypto.subtle.digest("SHA-512", Uint8Array.from(bytes)),
            ),
            await nativeContactProvider(),
          ),
        ),
    });
  }
  const { ed25519SecretKey: secret, ed25519PublicKey: pub } = identity;
  if (
    secret.length !== 64 ||
    pub.length !== 32 ||
    !pub.every((x, i) => secret[32 + i] === x)
  )
    throw Error("Invalid SDK signing key.");
  const existing = nativeSigners.get(secret);
  if (existing) return existing;
  const imported = (async () => {
    const id = hex(pub);
    const key = await ed25519PrivateKey(secret.subarray(0, 32));
    const signer: RollingSigner = Object.freeze({
      identity: id,
      sign: async (bytes: Uint8Array) =>
        hex(
          new Uint8Array(
            await crypto.subtle.sign("Ed25519", key, Uint8Array.from(bytes)),
          ),
        ),
    });
    const check = rollingBytes("sdk-key-binding", [id]);
    await verifyRollingSignature(id, check, await signer.sign(check));
    return signer;
  })();
  nativeSigners.set(secret, imported);
  return imported;
}
