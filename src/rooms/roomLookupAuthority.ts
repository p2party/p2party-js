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
import { readSigningIdentityId, contactProofBytes } from "../session/session";
import { hex, unhex } from "./volunteerChannels";
import { encodePass } from "./hostedBlindChat";

export function signedLookupFields(value: SignedRoomLookup) {
  return [lookupPolicyFields(value.policy), encodePass(unhex(value.signature))];
}
export function readSignedLookup(value: unknown): SignedRoomLookup {
  if (
    !Array.isArray(value) ||
    value.length !== 2 ||
    typeof value[1] !== "string" ||
    !/^[A-Za-z0-9_-]+$/u.test(value[1])
  )
    throw Error("Invalid lookup policy signature.");
  const raw = Uint8Array.from(
    atob(value[1].replaceAll("-", "+").replaceAll("_", "/")),
    (c) => c.charCodeAt(0),
  );
  const signature = hex(raw);
  if (!isSignature(signature) || encodePass(raw) !== value[1])
    throw Error("Invalid lookup policy signature.");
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
