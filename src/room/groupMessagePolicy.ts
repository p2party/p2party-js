import { GROUP_ENVELOPE_SUITE } from "./groupEnvelopeApi";
import { rollingBytes } from "./rollingGroupKeys";

/** Every hop between two members uses this pair-session suite. */
export const GROUP_HOP_SUITE = "hybrid-mlkem1024";
export type GroupMessagePolicy = Readonly<{
  envelope: typeof GROUP_ENVELOPE_SUITE;
  hop: typeof GROUP_HOP_SUITE;
}>;
/** The founder certifies this policy in the genesis record. A group can only
 * change it through a certified switch to a second approved suite, and none
 * exists yet. */
export const GROUP_MESSAGE_POLICY: GroupMessagePolicy = Object.freeze({
  envelope: GROUP_ENVELOPE_SUITE,
  hop: GROUP_HOP_SUITE,
});
export const GROUP_SESSION_POLICY = {
  wireVersion: 4,
  authMode: "nopin",
  pqMode: GROUP_HOP_SUITE,
} as const;

export function messagePolicyRecord(value: unknown): GroupMessagePolicy {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "envelope") ||
    !Object.hasOwn(value, "hop") ||
    (value as Record<string, unknown>).envelope !==
      GROUP_MESSAGE_POLICY.envelope ||
    (value as Record<string, unknown>).hop !== GROUP_MESSAGE_POLICY.hop
  )
    throw Error("This group uses a message policy this browser does not use.");
  return GROUP_MESSAGE_POLICY;
}
/** Ordered fields only: no object-key order enters the anchor or digest. */
export const messagePolicyFields = (p: GroupMessagePolicy) => [
  "message-policy",
  p.envelope,
  p.hop,
];
/** SHA-512 of the canonical policy encoding, as bound into every envelope. */
export async function groupPolicyDigest(
  policy: GroupMessagePolicy = GROUP_MESSAGE_POLICY,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(
    await crypto.subtle.digest(
      "SHA-512",
      rollingBytes("message-policy", messagePolicyFields(policy)),
    ),
  );
}
