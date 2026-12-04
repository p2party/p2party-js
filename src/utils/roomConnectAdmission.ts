import {
  DEFAULT_ROOM_POLICY_V2,
  canonicalizeRoomPolicyV2,
  roomPoliciesEqualV2,
} from "../roomPolicy";

import type { RoomPolicyV2 } from "../roomPolicy";

export interface RoomConnectAdmissionInput {
  readonly existingPolicy?: RoomPolicyV2;
  readonly persistedPolicy?: RoomPolicyV2;
  readonly requestedPolicy?: RoomPolicyV2;
  readonly providedPin?: unknown;
  readonly hasTransientPin: boolean;
}

/**
 * One pure admission decision for every public room-connect entry point.
 *
 * In particular, an empty Redux store does not imply a new no-PIN room when
 * IndexedDB retains an immutable PIN policy for the same capability.
 */
export const resolveRoomConnectAdmission = ({
  existingPolicy,
  persistedPolicy,
  requestedPolicy,
  providedPin,
  hasTransientPin,
}: RoomConnectAdmissionInput): RoomPolicyV2 => {
  if (
    persistedPolicy &&
    requestedPolicy &&
    !roomPoliciesEqualV2(persistedPolicy, requestedPolicy)
  )
    throw new Error("Persisted room policy is immutable");

  const policy = canonicalizeRoomPolicyV2(
    requestedPolicy ??
      existingPolicy ??
      persistedPolicy ??
      DEFAULT_ROOM_POLICY_V2,
  );
  if (policy.rendezvousMode !== "legacy-signaling")
    throw new Error("Private rendezvous room connections are not wired yet");

  if (policy.authMode === "pin") {
    if (providedPin !== undefined) {
      if (!(providedPin instanceof Uint8Array) || providedPin.length === 0)
        throw new Error("roomPinVault: PIN must be a non-empty Uint8Array");
    } else if (!hasTransientPin) {
      throw new Error("PIN room connection requires a PIN");
    }
  } else if (providedPin !== undefined) {
    throw new Error("PIN must not be provided for a no-PIN room");
  }

  return policy;
};
