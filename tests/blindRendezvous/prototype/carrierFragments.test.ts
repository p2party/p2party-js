import { expect, test } from "bun:test";
import { carrierPayloadCapacity } from "../../../src/blindRendezvous/carrierEnvelope";
import { deliveryProfileHash } from "../../../src/blindRendezvous/derivations";
import {
  CarrierFragmentReader,
  frameCarrierOperation,
} from "../../../src/blindRendezvous/prototype/carrierFragments";
import {
  publicScanBytesPerStore,
  selectPrototypeDeliveryProfile,
} from "../../../src/blindRendezvous/prototype/profile";

const compact = selectPrototypeDeliveryProfile("experimental-compact-v1");
const full = selectPrototypeDeliveryProfile("experimental-early-read-v1");

test("compact geometry binds a distinct descriptor with the same allocations, roles and request times", async () => {
  expect(await deliveryProfileHash(compact)).not.toEqual(
    await deliveryProfileHash(full),
  );
  expect(compact.cohortAllocationsPerWindow).toBe(
    full.cohortAllocationsPerWindow,
  );
  expect(compact.publicChunkObjectCount).toBe(full.publicChunkObjectCount);
  expect(
    compact.sizeClasses.map((c) => [c.appendSchedule, c.publicChunksPerWindow]),
  ).toEqual(
    full.sizeClasses.map((c) => [c.appendSchedule, c.publicChunksPerWindow]),
  );
  expect(publicScanBytesPerStore(compact)).toBe(141296);
  expect(publicScanBytesPerStore(full)).toBe(1380336);
});

for (const sizeClass of compact.sizeClasses) {
  test(`class ${sizeClass.id} carries the full legacy maximum with arbitrary ordering and duplicate slots`, () => {
    const capacity = carrierPayloadCapacity(sizeClass.fixedCarrierObjectBytes);
    const max = carrierPayloadCapacity(
      full.sizeClasses[sizeClass.id].fixedCarrierObjectBytes,
    );
    const message = Uint8Array.from({ length: max }, (_, i) => (i + 1) & 255);
    const single = message.subarray(0, capacity);
    const a = new CarrierFragmentReader(),
      b = new CarrierFragmentReader();
    expect(frameCarrierOperation(single, sizeClass)).toEqual([single]);
    expect(a.read(single, sizeClass, 1n)).toBe(single);
    const frames = frameCarrierOperation(message, sizeClass);
    expect(frames.length).toBeGreaterThan(1);
    expect(a.read(frames[0].subarray(0, -1), sizeClass, 1n)).toBeNull();
    const invalid = frames[0].slice();
    invalid.fill(255, 17, 21);
    expect(a.read(invalid, sizeClass, 1n)).toBeNull();
    // Each store must carry a complete copy before it is credited with custody.
    for (const frame of [...frames.slice(1)].reverse()) {
      expect(a.read(frame, sizeClass, 1n)).toBeNull();
      expect(a.read(frame, sizeClass, 1n)).toBeNull();
    }
    expect(b.read(frames[0], sizeClass, 1n)).toBeNull();
    expect(a.read(frames[0], sizeClass, 2n)).toEqual(message);
    expect(() =>
      frameCarrierOperation(new Uint8Array(max + 1), sizeClass),
    ).toThrow();
    const stale = new CarrierFragmentReader();
    stale.read(frames[0], sizeClass, 1n);
    for (const frame of frames.slice(1))
      expect(stale.read(frame, sizeClass, 200n)).toBeNull();
  });
}
