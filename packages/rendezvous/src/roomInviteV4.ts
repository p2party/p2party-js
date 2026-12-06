/** Parse and encode blind room invitations (`v4.`). */

import { base64urlNoPadDecode } from "./derivations";
import {
  copyBlindDefaultPolicy,
  decodeRoomPolicyV4,
  encodeRoomPolicyV4,
} from "./roomPolicyV4";

import type { RoomPolicyV4 } from "./roomPolicyV4";
import { BASE64URL } from "@p2party/protocol";

export const BLIND_ROOM_INVITE_VERSION = 4;
export const BLIND_ROOM_INVITE_PREFIX = "v4.";

/**
 * Bound on the canonical policy carried by a policy-bearing v4 fragment.
 *
 * Status: PROPOSED. The release registry freezes the final value together with
 * the binary policy codec; this bound only has to be large enough for a valid
 * `RoomPolicyV4` and small enough to keep a shared link scannable as a QR code.
 */
export const MAX_INVITE_POLICY_BYTES = 512;

export type BlindRoomInviteV4 =
  | { version: 4; form: "default"; capability: Uint8Array }
  | {
      version: 4;
      form: "room-policy";
      capability: Uint8Array;
      roomPolicy: RoomPolicyV4;
    };

export class RoomInviteParseError extends Error {
  override readonly name = "RoomInviteParseError";

  constructor(message: string) {
    super(`roomInvite: ${message}`);
  }
}

/**
 * Thrown when the legacy-named `signalingServerUrl` option is supplied with a
 * v4 invitation but no exact trusted alias maps it to a signed store
 * descriptor. Failing here is deliberate: silently ignoring the value or
 * substituting the default store would send the user somewhere they did not
 * ask for.
 */
export class BlindStoreAliasResolutionError extends Error {
  override readonly name = "BlindStoreAliasResolutionError";
  readonly code = "blind-store-alias-unmapped";
  readonly option = "signalingServerUrl";

  constructor() {
    super(
      "No trusted store descriptor is configured for the supplied signalingServerUrl.",
    );
  }
}

const fail = (message: string): never => {
  throw new RoomInviteParseError(message);
};

const CAPABILITY_BYTES = 32;
const CAPABILITY_COMPONENT_PATTERN = /^[A-Za-z0-9_-]{43}$/u;
const POLICY_COMPONENT_PATTERN = /^[A-Za-z0-9_-]+$/u;

const stripLeadingHash = (value: string): string =>
  value.startsWith("#") ? value.slice(1) : value;

/**
 * Parse a fragment into a closed versioned result, preserving the version.
 *
 * A leading `#` is accepted here and only here; it is not part of the
 * canonical invitation.
 */
export const parseRoomInvite = (fragment: string): BlindRoomInviteV4 => {
  if (typeof fragment !== "string") fail("invitation must be a string");
  const value = stripLeadingHash(fragment);
  if (!value.startsWith(BLIND_ROOM_INVITE_PREFIX))
    fail("Unsupported room invitation");
  return parseBlindRoomInviteV4(value);
};

const parseBlindRoomInviteV4 = (value: string): BlindRoomInviteV4 => {
  const body = value.slice(BLIND_ROOM_INVITE_PREFIX.length);
  const components = body.split(".");
  if (components.length > 2)
    fail("a v4 invitation has at most a capability and a policy component");

  const [capabilityComponent, policyComponent] = components;
  if (!CAPABILITY_COMPONENT_PATTERN.test(capabilityComponent))
    fail("v4 capability must be exactly 43 unpadded base64url characters");
  const capability = base64urlNoPadDecode(capabilityComponent);
  // Alternate encodings of the same 32 bytes are refused.
  if (
    capability.length !== CAPABILITY_BYTES ||
    capability.toBase64(BASE64URL) !== capabilityComponent
  )
    fail("v4 capability is not canonically encoded");

  if (policyComponent === undefined)
    return { version: 4, form: "default", capability };

  if (policyComponent.length === 0)
    fail("v4 policy component must not be empty");
  if (!POLICY_COMPONENT_PATTERN.test(policyComponent))
    fail("v4 policy component must be unpadded base64url");

  const policyBytes = base64urlNoPadDecode(policyComponent);
  if (policyBytes.length > MAX_INVITE_POLICY_BYTES)
    fail("v4 policy component exceeds the invitation policy bound");
  if (policyBytes.toBase64(BASE64URL) !== policyComponent)
    fail("v4 policy component is not canonically encoded");

  // decodeRoomPolicyV4 proves the bytes are the unique canonical encoding and
  // that the nested session policy selects blind-meeting-point.
  const roomPolicy = decodeRoomPolicyV4(policyBytes);
  return { version: 4, form: "room-policy", capability, roomPolicy };
};

/** The capability-only default fragment: `v4.<43-character-base64url>`. */
export const encodeBlindRoomInviteV4Default = (
  capability: Uint8Array,
): string => {
  if (!(capability instanceof Uint8Array))
    fail("capability must be a Uint8Array");
  if (capability.length !== CAPABILITY_BYTES)
    fail(`capability must be ${String(CAPABILITY_BYTES)} bytes`);
  return `${BLIND_ROOM_INVITE_PREFIX}${capability.toBase64(BASE64URL)}`;
};

/**
 * The policy-bearing fragment used by the advanced-room flow, so a PIN, PQ, or
 * cover choice survives sharing without appearing in an HTTP query.
 */
export const encodeBlindRoomInviteV4WithPolicy = (
  capability: Uint8Array,
  roomPolicy: RoomPolicyV4,
): string => {
  const policyBytes = encodeRoomPolicyV4(roomPolicy);
  if (policyBytes.length > MAX_INVITE_POLICY_BYTES)
    fail("canonical room policy exceeds the invitation policy bound");
  return `${encodeBlindRoomInviteV4Default(capability)}.${policyBytes.toBase64(BASE64URL)}`;
};

/**
 * The room policy an invitation resolves to.
 *
 * A bare v4 invitation resolves to the frozen default rather than to whatever
 * the current application default happens to be; a policy-bearing invitation
 * resolves to its exact decoded policy with no defaults merged in.
 */
export const resolveInviteRoomPolicy = (
  invite: BlindRoomInviteV4,
): RoomPolicyV4 =>
  invite.form === "default"
    ? // A fresh copy per call. `Object.freeze` cannot protect the bytes inside
      // `sessionPolicyV1`, so returning the module singleton would let any
      // holder mutate the byte-frozen default — and every later bare-v4 invite
      // on that client would then resolve to a different room than the same
      // link resolves to everywhere else.
      copyBlindDefaultPolicy()
    : invite.roomPolicy;
