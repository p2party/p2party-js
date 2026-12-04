import { describe, expect, test } from "bun:test";

import {
  DEFAULT_ROOM_POLICY_V1,
  ROOM_POLICY_V1_ENCODED_LEN,
  ROOM_POLICY_V2_HASH_LEN,
  canonicalizeRoomPolicyV1,
  decodeRoomPolicyV1,
  encodeRoomPolicyV1,
  hashRoomPolicyV2,
  roomPoliciesEqualV1,
} from "../src/roomPolicy";

import type { RoomPolicyV1 } from "../src/roomPolicy";

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

describe("canonical room policy V1", () => {
  test("default immediate/legacy policy has a fixed-width encoding and hash KAT", async () => {
    const encoded = encodeRoomPolicyV1(DEFAULT_ROOM_POLICY_V1);
    expect(encoded.length).toBe(ROOM_POLICY_V1_ENCODED_LEN);
    expect(hex(encoded)).toBe(
      "5032525001040001000000000000000000000000000000000000000000000000",
    );

    const hash = await hashRoomPolicyV2(DEFAULT_ROOM_POLICY_V1);
    expect(hash.length).toBe(ROOM_POLICY_V2_HASH_LEN);
    expect(hex(hash)).toBe(
      "f52115dc12131c3509008c0062087f2cc754fa986b8b2b7e05e22dfd89399e406c43fbc63f663b72fd2a16d6704eeb7434e3b3e2be1518736d8ff56c9fb69b75",
    );
  });

  test("scheduled PIN + hybrid-PQ policy round-trips byte-exact", () => {
    const policy: RoomPolicyV1 = {
      version: 1,
      revision: 17,
      wireVersion: 4,
      authMode: "pin",
      pqMode: "hybrid-mlkem768",
      rendezvousMode: "blind-meeting-point",
      coverMode: "scheduled",
      coverCadenceMs: 10_000,
      coverLanes: 2,
      coverFramesPerCell: 16,
      coverDurationEpochs: 4,
    };
    const encoded = encodeRoomPolicyV1(policy);
    const decoded = decodeRoomPolicyV1(encoded);

    expect(decoded).toEqual(policy);
    expect(hex(encodeRoomPolicyV1(decoded))).toBe(hex(encoded));
    expect(canonicalizeRoomPolicyV1(policy)).not.toBe(policy);
  });

  test("policy mismatches are visible in both equality and transcript hash", async () => {
    const pinPolicy: RoomPolicyV1 = {
      ...DEFAULT_ROOM_POLICY_V1,
      authMode: "pin",
    };

    expect(roomPoliciesEqualV1(DEFAULT_ROOM_POLICY_V1, pinPolicy)).toBe(false);
    expect(hex(await hashRoomPolicyV2(DEFAULT_ROOM_POLICY_V1))).not.toBe(
      hex(await hashRoomPolicyV2(pinPolicy)),
    );
  });

  test("rejects noncanonical bytes, unknown values, and out-of-range schedules", () => {
    const encoded = encodeRoomPolicyV1(DEFAULT_ROOM_POLICY_V1);

    expect(() => decodeRoomPolicyV1(encoded.subarray(0, 31))).toThrow(
      "invalid encoded policy length",
    );

    const reserved = Uint8Array.from(encoded);
    reserved[31] = 1;
    expect(() => decodeRoomPolicyV1(reserved)).toThrow(
      "non-zero reserved policy byte",
    );

    const unknownAuth = Uint8Array.from(encoded);
    unknownAuth[6] = 9;
    expect(() => decodeRoomPolicyV1(unknownAuth)).toThrow(
      "unsupported auth mode",
    );

    const classicalV3 = Uint8Array.from(encoded);
    classicalV3[7] = 0;
    expect(() => decodeRoomPolicyV1(classicalV3)).toThrow(
      "v3 requires a hybrid ML-KEM suite",
    );

    const noncanonicalImmediate = Uint8Array.from(encoded);
    new DataView(noncanonicalImmediate.buffer).setUint32(14, 10_000, false);
    expect(() => decodeRoomPolicyV1(noncanonicalImmediate)).toThrow(
      "immediate cover mode requires zero schedule fields",
    );

    expect(() =>
      encodeRoomPolicyV1({
        ...DEFAULT_ROOM_POLICY_V1,
        coverMode: "scheduled",
        coverCadenceMs: 999,
        coverLanes: 1,
        coverFramesPerCell: 1,
        coverDurationEpochs: 1,
      }),
    ).toThrow("scheduled cover cadence is out of range");

    expect(() =>
      encodeRoomPolicyV1({
        ...DEFAULT_ROOM_POLICY_V1,
        coverMode: "scheduled",
        coverCadenceMs: 10_000,
        coverLanes: 17,
        coverFramesPerCell: 1,
        coverDurationEpochs: 1,
      }),
    ).toThrow("scheduled cover lanes are out of range");

    expect(() =>
      encodeRoomPolicyV1({
        ...DEFAULT_ROOM_POLICY_V1,
        coverMode: "scheduled",
        coverCadenceMs: 1_000,
        coverLanes: 16,
        coverFramesPerCell: 16,
        coverDurationEpochs: 1,
      }),
    ).toThrow("below the transport timer granularity");
  });

  test("all ML-KEM parameter sets are canonical room-wide policy values", () => {
    const modes = [
      ["hybrid-mlkem768", 1],
      ["hybrid-mlkem512", 2],
      ["hybrid-mlkem1024", 3],
    ] as const;

    for (const [pqMode, tag] of modes) {
      const policy: RoomPolicyV1 = {
        ...DEFAULT_ROOM_POLICY_V1,
        pqMode,
      };
      const encoded = encodeRoomPolicyV1(policy);
      expect(encoded[7]).toBe(tag);
      expect(decodeRoomPolicyV1(encoded)).toEqual(policy);
    }
  });

  test("PIN bytes cannot be silently included in a policy object", () => {
    const withPin = {
      ...DEFAULT_ROOM_POLICY_V1,
      authMode: "pin",
      pin: new Uint8Array([1, 2, 3, 4]),
    };
    expect(() =>
      encodeRoomPolicyV1(withPin as unknown as RoomPolicyV1),
    ).toThrow("PIN bytes are never policy fields");

    const withHiddenPin = { ...DEFAULT_ROOM_POLICY_V1 };
    Object.defineProperty(withHiddenPin, "pin", {
      value: new Uint8Array([1, 2, 3, 4]),
      enumerable: false,
    });
    expect(() =>
      encodeRoomPolicyV1(withHiddenPin as unknown as RoomPolicyV1),
    ).toThrow("PIN bytes are never policy fields");
  });

  test("rejects accessors and non-plain policy records", () => {
    const withAccessor = { ...DEFAULT_ROOM_POLICY_V1 };
    Object.defineProperty(withAccessor, "revision", {
      get: () => 0,
      enumerable: true,
    });
    expect(() =>
      encodeRoomPolicyV1(withAccessor as unknown as RoomPolicyV1),
    ).toThrow("policy fields must be enumerable data properties");

    class PolicyRecord {
      version = 1 as const;
      revision = 0;
      wireVersion = 4 as const;
      authMode = "nopin" as const;
      pqMode = "hybrid-mlkem768" as const;
      rendezvousMode = "legacy-signaling" as const;
      coverMode = "immediate" as const;
      coverCadenceMs = 0;
      coverLanes = 0;
      coverFramesPerCell = 0;
      coverDurationEpochs = 0;
    }
    expect(() => encodeRoomPolicyV1(new PolicyRecord())).toThrow(
      "policy must be a plain record",
    );
  });
});

test("named room invitations require strongest bootstrap and application suites committed by a distinct policy format", async () => {
  const {
    DEFAULT_ROOM_POLICY_V2,
    encodeRoomPolicyV2,
    decodeRoomPolicyV2,
    hashRoomPolicyV3,
  } = await import("../src/roomPolicy");
  const encoded = encodeRoomPolicyV2(DEFAULT_ROOM_POLICY_V2);
  expect([encoded[4], encoded[7], encoded[24]]).toEqual([2, 3, 1]);
  expect(decodeRoomPolicyV2(encoded)).toEqual(DEFAULT_ROOM_POLICY_V2);
  expect(await hashRoomPolicyV3(DEFAULT_ROOM_POLICY_V2)).toHaveLength(64);
  expect(() =>
    decodeRoomPolicyV2(encodeRoomPolicyV1(DEFAULT_ROOM_POLICY_V1)),
  ).toThrow("new invitation");
  for (const [at, value] of [
    [4, 1],
    [7, 1],
    [7, 2],
    [24, 0],
    [24, 2],
    [25, 1],
  ]) {
    const changed = encoded.slice();
    changed[at] = value;
    expect(() => decodeRoomPolicyV2(changed)).toThrow();
  }
});
