import {
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import {
  lookupPolicyFields,
  readLookupPolicy,
  type RoomLookupPolicy,
  type SignedRoomLookup,
} from "./roomLookup";
import { readSigningIdentityId, contactProofBytes } from "@p2party/session";
import { BASE64URL, fromBase64Url } from "@p2party/protocol";

export function signedLookupFields(value: SignedRoomLookup) {
  return [
    lookupPolicyFields(value.policy),
    Uint8Array.fromHex(value.signature).toBase64(BASE64URL),
  ];
}
export function readSignedLookup(value: unknown): SignedRoomLookup {
  if (
    !Array.isArray(value) ||
    value.length !== 2 ||
    typeof value[1] !== "string" ||
    !/^[A-Za-z0-9_-]+$/u.test(value[1])
  )
    throw Error("Invalid lookup policy signature.");
  let raw: Uint8Array;
  try {
    raw = fromBase64Url(value[1]);
  } catch {
    throw Error("Invalid lookup policy signature.");
  }
  const signature = raw.toHex();
  if (!isSignature(signature)) throw Error("Invalid lookup policy signature.");
  return { policy: readLookupPolicy(value[0]), signature };
}
const signedBytes = (binding: unknown[], policy: RoomLookupPolicy) =>
  rollingBytes("room-address-lookup/v1", [
    ...binding,
    lookupPolicyFields(policy),
  ]);
export async function signRoomLookup(
  signer: RollingSigner,
  binding: unknown[],
  proposed: RoomLookupPolicy,
  measure: (value?: SignedRoomLookup) => number,
  maxLength: number,
) {
  let policy = proposed;
  const credential = readSigningIdentityId(signer.identity)?.credential;
  const signature = "00".repeat(
    credential ? contactProofBytes(credential.suite) : 64,
  );
  // A version-40 QR with medium correction carries at least 2,331 bytes.
  // These links contain only ASCII after encoding, including escaped Unicode.
  const budget = policy.mode === "auto" && measure() <= 2331 ? 2331 : maxLength;
  while (
    policy.mode === "auto" &&
    policy.hints.length &&
    measure({ policy, signature }) > budget
  )
    policy = { ...policy, hints: policy.hints.slice(0, -1) };
  if (policy.mode === "auto" && !policy.hints.length && !policy.exclude?.length)
    return undefined;
  if (measure({ policy, signature }) > maxLength)
    throw Error("The selected lookup policy is too large for this invitation.");
  return { policy, signature: await signer.sign(signedBytes(binding, policy)) };
}
export function verifyRoomLookup(
  signer: string,
  binding: unknown[],
  value: SignedRoomLookup,
) {
  return verifyRollingSignature(
    signer,
    signedBytes(binding, value.policy),
    value.signature,
  );
}
