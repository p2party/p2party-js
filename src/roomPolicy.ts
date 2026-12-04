import {
  PROTOCOL_VERSION,
  RATCHET_ROOT_SUITE_MLKEM512,
  RATCHET_ROOT_SUITE_MLKEM768,
  RATCHET_ROOT_SUITE_MLKEM1024,
} from "./utils/constants";

import type { RatchetRootSuite } from "./utils/constants";

/**
 * Canonical, non-secret room policy descriptor.
 *
 * The PIN is deliberately not a field: only the fact that CPace/PIN
 * authentication is required is authenticated with the policy. PIN bytes live
 * exclusively in the transient roomPinVault module.
 */
export type RoomAuthMode = "nopin" | "pin";
/**
 * The room creator fixes one authenticated hybrid bootstrap suite for every
 * edge in the room. Peers never negotiate, downgrade, or fall back: a policy
 * mismatch changes the transcript and makes the handshake fail closed.
 */
export type RoomPqMode =
  "hybrid-mlkem512" | "hybrid-mlkem768" | "hybrid-mlkem1024";
export type RoomRendezvousMode =
  "legacy-signaling" | "opaque-token" | "blind-meeting-point";
export type RoomCoverMode = "immediate" | "scheduled";

export const roomPqModeToParameterSet = (
  mode: RoomPqMode,
): 512 | 768 | 1024 => {
  if (mode === "hybrid-mlkem512") return 512;
  if (mode === "hybrid-mlkem768") return 768;
  if (mode === "hybrid-mlkem1024") return 1024;
  throw new Error("roomPolicy: unsupported PQ mode");
};

export const roomPqModeToRootSuite = (mode: RoomPqMode): RatchetRootSuite => {
  if (mode === "hybrid-mlkem512") return RATCHET_ROOT_SUITE_MLKEM512;
  if (mode === "hybrid-mlkem768") return RATCHET_ROOT_SUITE_MLKEM768;
  if (mode === "hybrid-mlkem1024") return RATCHET_ROOT_SUITE_MLKEM1024;
  throw new Error("roomPolicy: unsupported PQ mode");
};

export const rootSuiteToRoomPqMode = (suite: RatchetRootSuite): RoomPqMode => {
  if (suite === RATCHET_ROOT_SUITE_MLKEM512) return "hybrid-mlkem512";
  if (suite === RATCHET_ROOT_SUITE_MLKEM768) return "hybrid-mlkem768";
  if (suite === RATCHET_ROOT_SUITE_MLKEM1024) return "hybrid-mlkem1024";
  throw new Error("roomPolicy: unsupported ratchet root suite");
};

export interface RoomPolicyV1 {
  version: 1;
  revision: number;
  wireVersion: 4;
  authMode: RoomAuthMode;
  pqMode: RoomPqMode;
  rendezvousMode: RoomRendezvousMode;
  coverMode: RoomCoverMode;
  coverCadenceMs: number;
  coverLanes: number;
  coverFramesPerCell: number;
  coverDurationEpochs: number;
}

export const ROOM_POLICY_V1_ENCODED_LEN = 32;
export const ROOM_POLICY_V2_HASH_LEN = 64;

export const MIN_COVER_CADENCE_MS = 1_000;
export const MAX_COVER_CADENCE_MS = 3_600_000;
// With one outbound and one inbound lane set plus cycle rollover, 16 lanes can
// transiently consume 64 SCTP streams—the existing per-edge channel budget.
export const MAX_COVER_LANES = 16;
export const MAX_COVER_FRAMES_PER_CELL = 1_024;
export const MIN_COVER_SLOT_MS = 25;

const MAGIC = new Uint8Array([0x50, 0x32, 0x52, 0x50]); // "P2RP"
const POLICY_FORMAT_VERSION = 1;
const RESERVED_START = 24;
const POLICY_HASH_DOMAIN = new TextEncoder().encode(
  "p2party/room-policy/v2\u0000",
);

const POLICY_KEYS = new Set([
  "version",
  "revision",
  "wireVersion",
  "authMode",
  "pqMode",
  "rendezvousMode",
  "coverMode",
  "coverCadenceMs",
  "coverLanes",
  "coverFramesPerCell",
  "coverDurationEpochs",
]);

const AUTH_MODE_TO_BYTE: Record<RoomAuthMode, number> = {
  nopin: 0,
  pin: 1,
};
const PQ_MODE_TO_BYTE: Record<RoomPqMode, number> = {
  "hybrid-mlkem768": 1,
  "hybrid-mlkem512": 2,
  "hybrid-mlkem1024": 3,
};
const RENDEZVOUS_MODE_TO_BYTE: Record<RoomRendezvousMode, number> = {
  "legacy-signaling": 0,
  "opaque-token": 1,
  "blind-meeting-point": 2,
};
const COVER_MODE_TO_BYTE: Record<RoomCoverMode, number> = {
  immediate: 0,
  scheduled: 1,
};

const byteToAuthMode = (value: number): RoomAuthMode => {
  if (value === 0) return "nopin";
  if (value === 1) return "pin";
  throw new Error("roomPolicy: unsupported auth mode");
};

const byteToPqMode = (value: number): RoomPqMode => {
  if (value === 1) return "hybrid-mlkem768";
  if (value === 2) return "hybrid-mlkem512";
  if (value === 3) return "hybrid-mlkem1024";
  if (value === 0)
    throw new Error("roomPolicy: v3 requires a hybrid ML-KEM suite");
  throw new Error("roomPolicy: unsupported PQ mode");
};

const byteToRendezvousMode = (value: number): RoomRendezvousMode => {
  if (value === 0) return "legacy-signaling";
  if (value === 1) return "opaque-token";
  if (value === 2) return "blind-meeting-point";
  throw new Error("roomPolicy: unsupported rendezvous mode");
};

const byteToCoverMode = (value: number): RoomCoverMode => {
  if (value === 0) return "immediate";
  if (value === 1) return "scheduled";
  throw new Error("roomPolicy: unsupported cover mode");
};

const assertUnsignedInteger = (
  name: string,
  value: number,
  max: number,
): void => {
  if (!Number.isSafeInteger(value) || value < 0 || value > max)
    throw new Error(`roomPolicy: ${name} is out of range`);
};

const assertExactShape = (
  policy: RoomPolicyV1 | RoomPolicyV2,
  keysExpected = POLICY_KEYS,
): void => {
  if (policy === null || typeof policy !== "object" || Array.isArray(policy))
    throw new Error("roomPolicy: policy must be an object");

  const prototype = Object.getPrototypeOf(policy);
  if (prototype !== Object.prototype && prototype !== null)
    throw new Error("roomPolicy: policy must be a plain record");

  const keys = Reflect.ownKeys(policy);
  if (
    keys.length !== keysExpected.size ||
    keys.some((key) => typeof key !== "string" || !keysExpected.has(key))
  )
    throw new Error(
      "roomPolicy: policy has missing or unexpected fields (PIN bytes are never policy fields)",
    );

  for (const key of keysExpected) {
    const descriptor = Object.getOwnPropertyDescriptor(policy, key);
    if (
      descriptor === undefined ||
      !("value" in descriptor) ||
      !descriptor.enumerable
    )
      throw new Error(
        "roomPolicy: policy fields must be enumerable data properties",
      );
  }
};

function assertKnownStringValue<T extends string>(
  name: string,
  value: unknown,
  table: Record<T, number>,
): asserts value is T {
  if (typeof value !== "string" || !Object.hasOwn(table, value))
    throw new Error(`roomPolicy: unsupported ${name}`);
}

export const validateRoomPolicyV1 = (policy: RoomPolicyV1): void => {
  assertExactShape(policy);

  if (policy.version !== POLICY_FORMAT_VERSION)
    throw new Error("roomPolicy: unsupported policy version");
  if (policy.wireVersion !== PROTOCOL_VERSION)
    throw new Error("roomPolicy: unsupported wire version");

  assertUnsignedInteger("revision", policy.revision, 0xffffffff);
  assertKnownStringValue("auth mode", policy.authMode, AUTH_MODE_TO_BYTE);
  assertKnownStringValue("PQ mode", policy.pqMode, PQ_MODE_TO_BYTE);
  assertKnownStringValue(
    "rendezvous mode",
    policy.rendezvousMode,
    RENDEZVOUS_MODE_TO_BYTE,
  );
  assertKnownStringValue("cover mode", policy.coverMode, COVER_MODE_TO_BYTE);

  assertUnsignedInteger("cover cadence", policy.coverCadenceMs, 0xffffffff);
  assertUnsignedInteger("cover lanes", policy.coverLanes, 0xffff);
  assertUnsignedInteger(
    "cover frames per cell",
    policy.coverFramesPerCell,
    0xffff,
  );
  assertUnsignedInteger(
    "cover duration epochs",
    policy.coverDurationEpochs,
    0xffff,
  );

  if (policy.coverMode === "immediate") {
    if (
      policy.coverCadenceMs !== 0 ||
      policy.coverLanes !== 0 ||
      policy.coverFramesPerCell !== 0 ||
      policy.coverDurationEpochs !== 0
    )
      throw new Error(
        "roomPolicy: immediate cover mode requires zero schedule fields",
      );
    return;
  }

  if (
    policy.coverCadenceMs < MIN_COVER_CADENCE_MS ||
    policy.coverCadenceMs > MAX_COVER_CADENCE_MS
  )
    throw new Error("roomPolicy: scheduled cover cadence is out of range");
  if (policy.coverLanes < 1 || policy.coverLanes > MAX_COVER_LANES)
    throw new Error("roomPolicy: scheduled cover lanes are out of range");
  if (
    policy.coverFramesPerCell < 1 ||
    policy.coverFramesPerCell > MAX_COVER_FRAMES_PER_CELL
  )
    throw new Error(
      "roomPolicy: scheduled cover frames per cell are out of range",
    );
  if (
    policy.coverCadenceMs / (policy.coverLanes * policy.coverFramesPerCell) <
    MIN_COVER_SLOT_MS
  )
    throw new Error(
      "roomPolicy: scheduled cover slots are below the transport timer granularity",
    );
  if (policy.coverDurationEpochs < 1)
    throw new Error(
      "roomPolicy: scheduled cover duration epochs are out of range",
    );
};

/**
 * Fixed-width V1 wire form (all integers big-endian):
 *
 *   magic(4) | format(1) | wire(1) | auth(1) | pq(1) |
 *   rendezvous(1) | cover(1) | revision(4) | cadence_ms(4) |
 *   lanes(2) | frames_per_cell(2) | duration_epochs(2) | reserved_zero(8)
 */
export const encodeRoomPolicyV1 = (policy: RoomPolicyV1): Uint8Array => {
  validateRoomPolicyV1(policy);

  const encoded = new Uint8Array(ROOM_POLICY_V1_ENCODED_LEN);
  encoded.set(MAGIC, 0);
  encoded[4] = POLICY_FORMAT_VERSION;
  encoded[5] = policy.wireVersion;
  encoded[6] = AUTH_MODE_TO_BYTE[policy.authMode];
  encoded[7] = PQ_MODE_TO_BYTE[policy.pqMode];
  encoded[8] = RENDEZVOUS_MODE_TO_BYTE[policy.rendezvousMode];
  encoded[9] = COVER_MODE_TO_BYTE[policy.coverMode];

  const view = new DataView(
    encoded.buffer,
    encoded.byteOffset,
    encoded.byteLength,
  );
  view.setUint32(10, policy.revision, false);
  view.setUint32(14, policy.coverCadenceMs, false);
  view.setUint16(18, policy.coverLanes, false);
  view.setUint16(20, policy.coverFramesPerCell, false);
  view.setUint16(22, policy.coverDurationEpochs, false);
  return encoded;
};

export const decodeRoomPolicyV1 = (encoded: Uint8Array): RoomPolicyV1 => {
  if (!(encoded instanceof Uint8Array))
    throw new Error("roomPolicy: encoded policy must be a Uint8Array");
  if (encoded.length !== ROOM_POLICY_V1_ENCODED_LEN)
    throw new Error("roomPolicy: invalid encoded policy length");
  for (let i = 0; i < MAGIC.length; i++) {
    if (encoded[i] !== MAGIC[i])
      throw new Error("roomPolicy: invalid policy magic");
  }
  for (let i = RESERVED_START; i < encoded.length; i++) {
    if (encoded[i] !== 0)
      throw new Error("roomPolicy: non-zero reserved policy byte");
  }

  const view = new DataView(
    encoded.buffer,
    encoded.byteOffset,
    encoded.byteLength,
  );
  const policy: RoomPolicyV1 = {
    version: encoded[4] as 1,
    wireVersion: encoded[5] as 4,
    authMode: byteToAuthMode(encoded[6]),
    pqMode: byteToPqMode(encoded[7]),
    rendezvousMode: byteToRendezvousMode(encoded[8]),
    coverMode: byteToCoverMode(encoded[9]),
    revision: view.getUint32(10, false),
    coverCadenceMs: view.getUint32(14, false),
    coverLanes: view.getUint16(18, false),
    coverFramesPerCell: view.getUint16(20, false),
    coverDurationEpochs: view.getUint16(22, false),
  };

  // Re-validation enforces semantic canonicality (including zero schedule
  // fields in immediate mode) and rejects unsupported format/wire versions.
  validateRoomPolicyV1(policy);
  return policy;
};

/** Validate and return a detached plain-object copy suitable for Redux state. */
export const canonicalizeRoomPolicyV1 = (policy: RoomPolicyV1): RoomPolicyV1 =>
  decodeRoomPolicyV1(encodeRoomPolicyV1(policy));

export const roomPoliciesEqualV1 = (
  left: RoomPolicyV1,
  right: RoomPolicyV1,
): boolean => {
  const a = encodeRoomPolicyV1(left);
  const b = encodeRoomPolicyV1(right);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
};

/** SHA-512(domain || canonical fixed-width policy); suitable for transcript CI. */
export const hashRoomPolicyV2 = async (
  policy: RoomPolicyV1,
): Promise<Uint8Array> => {
  const encoded = encodeRoomPolicyV1(policy);
  const input = new Uint8Array(POLICY_HASH_DOMAIN.length + encoded.length);
  input.set(POLICY_HASH_DOMAIN, 0);
  input.set(encoded, POLICY_HASH_DOMAIN.length);
  const digest = await globalThis.crypto.subtle.digest("SHA-512", input);
  return new Uint8Array(digest);
};

/**
 * Current v3 behavior: no PIN, mandatory hybrid ML-KEM-768, legacy
 * signaling rendezvous, and immediate/no-cover delivery.
 */
export const DEFAULT_ROOM_POLICY_V1: Readonly<RoomPolicyV1> = Object.freeze({
  version: 1,
  revision: 0,
  wireVersion: 4,
  authMode: "nopin",
  pqMode: "hybrid-mlkem768",
  rendezvousMode: "legacy-signaling",
  coverMode: "immediate",
  coverCadenceMs: 0,
  coverLanes: 0,
  coverFramesPerCell: 0,
  coverDurationEpochs: 0,
});

export const NAMED_MESSAGE_SUITE = "mlkem1024-hqc5-v510-v1" as const;
export type RoomPolicyV2 = Omit<RoomPolicyV1, "version" | "pqMode"> & {
  version: 2;
  pqMode: "hybrid-mlkem1024";
  messageSuite: typeof NAMED_MESSAGE_SUITE;
};
const namedPolicyKeys = new Set([...POLICY_KEYS, "messageSuite"]);
export const DEFAULT_ROOM_POLICY_V2: Readonly<RoomPolicyV2> = Object.freeze({
  ...DEFAULT_ROOM_POLICY_V1,
  version: 2,
  pqMode: "hybrid-mlkem1024",
  messageSuite: NAMED_MESSAGE_SUITE,
});

/** Named policy format 2 retains the original fixed-width geometry. Byte 24
 * selects the mandatory confirmed application-message suite. */
export function encodeRoomPolicyV2(policy: RoomPolicyV2): Uint8Array {
  assertExactShape(policy, namedPolicyKeys);
  if (
    policy.version !== 2 ||
    policy.pqMode !== "hybrid-mlkem1024" ||
    policy.messageSuite !== NAMED_MESSAGE_SUITE
  )
    throw Error(
      "Named rooms require ML-KEM-1024 and confirmed ML-KEM-1024 + HQC-5 message exchanges",
    );
  const { messageSuite: _messageSuite, ...common } = policy;
  const bytes = encodeRoomPolicyV1({ ...common, version: 1 });
  bytes[4] = 2;
  bytes[24] = 1;
  return bytes;
}
export function decodeRoomPolicyV2(encoded: Uint8Array): RoomPolicyV2 {
  if (
    !(encoded instanceof Uint8Array) ||
    encoded.length !== ROOM_POLICY_V1_ENCODED_LEN ||
    encoded[4] !== 2 ||
    encoded[7] !== 3 ||
    encoded[24] !== 1
  )
    throw Error(
      "Unsupported named room policy. Ask a member for a new invitation.",
    );
  const common = Uint8Array.from(encoded);
  common[4] = 1;
  common[24] = 0;
  return {
    ...decodeRoomPolicyV1(common),
    version: 2,
    pqMode: "hybrid-mlkem1024",
    messageSuite: NAMED_MESSAGE_SUITE,
  };
}
export function validateRoomPolicyV2(policy: RoomPolicyV2): void {
  encodeRoomPolicyV2(policy);
}
export const canonicalizeRoomPolicyV2 = (policy: RoomPolicyV2): RoomPolicyV2 =>
  decodeRoomPolicyV2(encodeRoomPolicyV2(policy));
export function roomPoliciesEqualV2(
  left: RoomPolicyV2,
  right: RoomPolicyV2,
): boolean {
  const a = encodeRoomPolicyV2(left),
    b = encodeRoomPolicyV2(right);
  return a.every((byte, i) => byte === b[i]);
}
export async function hashRoomPolicyV3(
  policy: RoomPolicyV2,
): Promise<Uint8Array> {
  const domain = new TextEncoder().encode("p2party/room-policy/v3\0");
  const input = new Uint8Array(domain.length + ROOM_POLICY_V1_ENCODED_LEN);
  input.set(domain);
  input.set(encodeRoomPolicyV2(policy), domain.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-512", input));
}
