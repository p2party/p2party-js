import { snapshotByteInput } from "../cryptography/byteInput";
import { sign, verify } from "../cryptography/ed25519";
import { sha512 } from "../cryptography/webCryptoSha512";
import {
  bytes32,
  bytes64,
  bytesEqual,
  decodeCanonicalStrict,
  encodeCanonical,
  record,
  u8,
  u64,
} from "./canonicalSchema";
import {
  concatBytes,
  domain,
  prototypeStoreCompatibilityHash,
} from "./derivations";
import {
  publicStoreCheckpointV1Schema,
  storeDescriptorV1Schema,
} from "./schemas";
import {
  descriptorChainStart,
  descriptorHash,
  storeDescriptorAuthentic,
  storeId,
} from "./storeDescriptor";
import type { LibCrypto } from "../cryptography/libcrypto";
import type { StoreDescriptorV1 } from "./storeDescriptor";

/** The operator's previously pinned identity and its exact, signed public checkpoint. */
export interface PreviousStoreEpoch {
  checkpoint: Uint8Array;
  storePublicKey: Uint8Array;
}

const transitionFields = [
  { name: "version", type: u8 },
  { name: "previousCheckpointSha512", type: bytes64 },
  { name: "nextStoreId", type: bytes32 },
  { name: "nextDescriptorHash", type: bytes32 },
  { name: "nextProfileHash", type: bytes32 },
  { name: "nextChainStart", type: u64 },
];
const bodySchema = record("StoreEpochTransitionBodyV1", transitionFields);
const signedSchema = record("StoreEpochTransitionV1", [
  ...transitionFields,
  { name: "signature", type: bytes64 },
]);
const signingDomain = domain("p2party/store-epoch-transition/v1\0");

async function transitionBody(
  previous: PreviousStoreEpoch,
  nextDescriptor: StoreDescriptorV1,
  profileHash: Uint8Array,
  module?: LibCrypto,
) {
  const priorBytes = snapshotByteInput(
    previous.checkpoint,
    "previous checkpoint",
    { exactLength: 245 },
  );
  const old = decodeCanonicalStrict(
    publicStoreCheckpointV1Schema,
    priorBytes,
  ) as { version: number };
  const key = snapshotByteInput(previous.storePublicKey, "previous signer", {
    exactLength: 32,
  });
  const next = decodeCanonicalStrict(
    storeDescriptorV1Schema,
    encodeCanonical(storeDescriptorV1Schema, nextDescriptor),
  ) as StoreDescriptorV1;
  const profile = snapshotByteInput(profileHash, "new profile", {
    exactLength: 32,
  });
  const start = descriptorChainStart(next, profile);
  if (
    old.version !== 1 ||
    start === null ||
    !bytesEqual(key, next.storeIdentityEd25519Key)
  )
    throw new Error(
      "The new epoch must continue the pinned store identity and declare its profile start.",
    );
  const [
    authentic,
    compatibility,
    previousCheckpointSha512,
    nextStoreId,
    nextDescriptorHash,
  ] = await Promise.all([
    storeDescriptorAuthentic(next, module),
    prototypeStoreCompatibilityHash(profile),
    sha512(priorBytes),
    storeId(key),
    descriptorHash(next),
  ]);
  if (!authentic.valid || !bytesEqual(next.compatibilityHash, compatibility))
    throw new Error("Invalid new-epoch store descriptor.");
  const body = {
    version: 1,
    previousCheckpointSha512,
    nextStoreId,
    nextDescriptorHash,
    nextProfileHash: profile,
    nextChainStart: start,
  };
  return {
    key,
    body,
    message: concatBytes(signingDomain, encodeCanonical(bodySchema, body)),
  };
}

export async function signStoreEpochTransition(
  previous: PreviousStoreEpoch,
  nextDescriptor: StoreDescriptorV1,
  nextProfileHash: Uint8Array,
  signingSecretKey: Uint8Array,
  module?: LibCrypto,
): Promise<Uint8Array> {
  const secret = snapshotByteInput(signingSecretKey, "store signing secret", {
    exactLength: 64,
  });
  try {
    const { key, body, message } = await transitionBody(
      previous,
      nextDescriptor,
      nextProfileHash,
      module,
    );
    const signature = await sign(message, secret, module);
    if (!(await verify(message, signature, key, module)))
      throw new Error("The signing key does not own this store.");
    return encodeCanonical(signedSchema, { ...body, signature });
  } finally {
    secret.fill(0);
  }
}

export async function verifyStoreEpochTransition(
  transitionBytes: Uint8Array,
  previous: PreviousStoreEpoch,
  nextDescriptor: StoreDescriptorV1,
  nextProfileHash: Uint8Array,
  module?: LibCrypto,
): Promise<boolean> {
  try {
    const encoded = snapshotByteInput(
      transitionBytes,
      "store epoch transition",
      { exactLength: 233 },
    );
    const { signature, ...claimed } = decodeCanonicalStrict(
      signedSchema,
      encoded,
    ) as Record<string, unknown> & { signature: Uint8Array };
    const { key, body, message } = await transitionBody(
      previous,
      nextDescriptor,
      nextProfileHash,
      module,
    );
    return (
      bytesEqual(
        encodeCanonical(bodySchema, claimed),
        encodeCanonical(bodySchema, body),
      ) && (await verify(message, signature, key, module))
    );
  } catch {
    return false;
  }
}
