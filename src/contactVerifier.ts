import {
  contactSuites,
  requireContactCredential,
  type ContactCredential,
  type ContactPqSuite,
  type ContactSignatureProvider,
} from "./contactIdentity";
import { snapshotByteInput } from "./cryptography/byteInput";
import { joinBytes, uint8ArrayToHex } from "./utils/uint8array";

export {
  contactSuites,
  contactProofBytes,
  isContactPqSuite,
  isContactProofHex,
  isSigningProofHex,
  readSigningIdentityId,
  signingIdentityId,
  type ContactCredential,
  type ContactPqSuite,
  type IdentitySigningSuite,
} from "./contactIdentity";
const utf8 = new TextEncoder();
const identityDomain = utf8.encode("p2party/signing-identity/v2\0");
const proofContexts = {
  session: "p2party/session/contact-proof/v1",
  login: "p2party/signaling/login-proof/v1",
  group: "p2party/private-group/record-proof/v1",
} as const;
export type ProofUse = keyof typeof proofContexts;
export function proofContext(use: ProofUse): Uint8Array {
  if (!Object.hasOwn(proofContexts, use))
    throw new Error("Unknown identity proof purpose");
  return utf8.encode(proofContexts[use]);
}

export async function fingerprint(suite: ContactPqSuite, pub: Uint8Array) {
  const bytes = joinBytes(
    identityDomain,
    Uint8Array.of(contactSuites[suite].id),
    pub,
  );
  return uint8ArrayToHex(
    new Uint8Array(await crypto.subtle.digest("SHA-512", bytes)),
  );
}

type NativeVerify = (
  ...args: Parameters<ContactSignatureProvider["verifyNativeSignature"]>
) => boolean | Promise<boolean>;

/** Verify the suite, the pinned full-key commitment and the purpose-bound signature.
 * Native verifier failures propagate separately from a negative cryptographic verdict. */
export async function checkContactProof(
  use: ProofUse,
  received: Uint8Array,
  peer: ContactCredential,
  digest: Uint8Array,
  verify: NativeVerify,
): Promise<boolean> {
  requireContactCredential(peer);
  const context = proofContext(use);
  const message = snapshotByteInput(digest, "verification digest", {
    exactLength: 64,
  });
  const suite = contactSuites[peer.suite];
  const frame = snapshotByteInput(received, "contact proof", {
    exactLength: 1 + suite.publicKey + suite.signature,
  });
  const pub = frame.subarray(1, 1 + suite.publicKey);
  if (
    frame[0] !== suite.id ||
    (await fingerprint(peer.suite, pub)) !== peer.fingerprint
  )
    return false;
  return verify(
    suite.id,
    frame.subarray(1 + suite.publicKey),
    message,
    pub,
    context,
  );
}
