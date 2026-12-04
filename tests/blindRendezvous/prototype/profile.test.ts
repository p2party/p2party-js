import { describe, expect, test } from "bun:test";

import {
  PROTOTYPE_DELIVERY_PROFILE_V0,
  ProfileGeometryError,
  carrierObjectWireBytes,
  profileGeometry,
  selectPrototypeDeliveryProfile,
  sizeClassForPayloadClass,
  storeFinalizationIntervalMs,
  validateDeliveryProfileGeometry,
  withDeliveryWindowMs,
} from "../../../src/blindRendezvous/prototype/profile";
import { deliveryProfileHash } from "../../../src/blindRendezvous/derivations";

describe("prototype delivery profile", () => {
  test("the shipped constant satisfies every §4.3 inequality", () => {
    expect(() =>
      validateDeliveryProfileGeometry(PROTOTYPE_DELIVERY_PROFILE_V0),
    ).not.toThrow();
  });

  test("pins each named profile with its measured role order and hash", async () => {
    const pinned = selectPrototypeDeliveryProfile();
    const candidate = selectPrototypeDeliveryProfile(
      "experimental-critical-later-v1",
    );
    expect(pinned).toBe(PROTOTYPE_DELIVERY_PROFILE_V0);
    expect(
      candidate.sizeClasses.map((c) =>
        c.appendSchedule.map((slot) => slot.role),
      ),
    ).toEqual([
      ["state-replication", "identity-bootstrap", "safety-control"],
      ["state-replication", "safety-control"],
    ]);
    expect(Buffer.from(await deliveryProfileHash(pinned)).toString("hex")).toBe(
      "9a0eb4e147f29b4908f24bb55a123e447a4ba6dbb1cc420f342a0dab113a7827",
    );
    expect(
      Buffer.from(await deliveryProfileHash(candidate)).toString("hex"),
    ).toBe("8a4bb94aad35febad32fefe26bf988cead81834a1b64ce2f074f809233cfb3a0");
    expect(
      selectPrototypeDeliveryProfile("experimental-critical-later-v1", 2000n),
    ).toEqual(withDeliveryWindowMs(candidate, 2000n));
    expect(() => selectPrototypeDeliveryProfile("other")).toThrow(
      ProfileGeometryError,
    );
  });

  test("short windows keep the fixed cover geometry and wake before the earliest read", () => {
    for (const w of [100n, 115n, 125n, 500n, 2000n, 4000n]) {
      const early = selectPrototypeDeliveryProfile(
        "experimental-early-read-v1",
        w,
      );
      const previous = selectPrototypeDeliveryProfile(
        "experimental-critical-later-v1",
        w,
      );
      expect(early.cohortAllocationsPerWindow).toBe(
        previous.cohortAllocationsPerWindow,
      );
      expect(early.publicChunkObjectCount).toBe(
        previous.publicChunkObjectCount,
      );
      for (const [i, bucket] of early.sizeClasses.entries()) {
        const reference = previous.sizeClasses[i];
        expect({
          ...bucket,
          appendSchedule: bucket.appendSchedule.map((entry) => entry.role),
        }).toEqual({
          ...reference,
          appendSchedule: reference.appendSchedule.map((entry) => entry.role),
        });
      }
      const slack =
        w -
        early.chunkFinalizationOffsetMs +
        early.publicReadOffsetMs -
        early.maxScheduleSkewMs;
      expect(BigInt(storeFinalizationIntervalMs(early) * 2) <= slack).toBe(
        true,
      );
    }
  });

  test("publicChunksPerWindow is minimal for scheduledObjects", () => {
    const p = PROTOTYPE_DELIVERY_PROFILE_V0;
    for (const c of p.sizeClasses) {
      const scheduled =
        p.cohortAllocationsPerWindow *
        p.roomSlotsPerClient *
        c.appendSchedule.length;
      expect(c.publicChunksPerWindow).toBe(
        Math.ceil(scheduled / p.publicChunkObjectCount),
      );
    }
  });

  test("rejects a schedule whose append precedes the allocation budget", () => {
    const bad = {
      ...PROTOTYPE_DELIVERY_PROFILE_V0,
      sizeClasses: PROTOTYPE_DELIVERY_PROFILE_V0.sizeClasses.map((c) => ({
        ...c,
        appendSchedule: c.appendSchedule.map((e, i) =>
          i === 0 ? { ...e, offsetMs: 800n } : e,
        ),
      })),
    };
    expect(() => validateDeliveryProfileGeometry(bad)).toThrow(
      ProfileGeometryError,
    );
  });

  test("rejects a missing identity-bootstrap role in class 0", () => {
    const bad = {
      ...PROTOTYPE_DELIVERY_PROFILE_V0,
      sizeClasses: PROTOTYPE_DELIVERY_PROFILE_V0.sizeClasses.map((c) =>
        c.id === 0
          ? {
              ...c,
              appendSchedule: c.appendSchedule.map((e) => ({
                ...e,
                role: "safety-control" as const,
              })),
            }
          : c,
      ),
    };
    expect(() => validateDeliveryProfileGeometry(bad)).toThrow(
      ProfileGeometryError,
    );
  });

  test("geometry projection and class lookup", () => {
    const g = profileGeometry(PROTOTYPE_DELIVERY_PROFILE_V0);
    expect(g.sizeClasses.map((c) => c.id)).toEqual([0, 1]);
    expect(sizeClassForPayloadClass(PROTOTYPE_DELIVERY_PROFILE_V0, 1).id).toBe(
      1,
    );
  });

  test("wire object length is header plus the class body", async () => {
    const digest = await deliveryProfileHash(PROTOTYPE_DELIVERY_PROFILE_V0);
    expect(
      carrierObjectWireBytes(PROTOTYPE_DELIVERY_PROFILE_V0, 0, digest),
    ).toBe(1 + 32 + 8 + 1 + 32 + 24 + 4 + 8192);
  });

  test("withDeliveryWindowMs scales offsets and stays valid", () => {
    const fast = withDeliveryWindowMs(PROTOTYPE_DELIVERY_PROFILE_V0, 2000n);
    expect(fast.deliveryWindowMs).toBe(2000n);
    expect(fast.chunkFinalizationOffsetMs).toBe(1400n);
    expect(() => validateDeliveryProfileGeometry(fast)).not.toThrow();
  });
});
