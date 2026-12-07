import { carrierPayloadCapacity } from "./carrierEnvelope";
import {
  PROTOTYPE_DELIVERY_PROFILE_V0,
  type DeliverySizeClassV1,
} from "./profile";
import { randomBytes } from "@p2party/crypto";

// Canonical V1 operations start with byte 1. This discriminator exists only
// inside a room-authenticated carrier selected by a signed codec-2 profile.
const fragmentTag = 0xf2;
const idBytes = 16;
const lengthOffset = 1 + idBytes;
const indexOffset = lengthOffset + 4;
const headerBytes = indexOffset + 2;
const maxIncompletePerStore = 16;

const originalCapacity = (sizeClass: DeliverySizeClassV1) =>
  carrierPayloadCapacity(
    PROTOTYPE_DELIVERY_PROFILE_V0.sizeClasses[sizeClass.operationPayloadClass]
      .fixedCarrierObjectBytes,
  );

export function frameCarrierOperation(
  operation: Uint8Array,
  sizeClass: DeliverySizeClassV1,
): readonly Uint8Array[] {
  const capacity = carrierPayloadCapacity(sizeClass.fixedCarrierObjectBytes);
  if (operation.length <= capacity) return [operation];
  if (operation.length > originalCapacity(sizeClass))
    throw Error("Operation exceeds its delivery class");
  const stride = capacity - headerBytes;
  if (stride <= 0) throw Error("Carrier cannot fit a fragment");
  const id = randomBytes(idBytes);
  const frames: Uint8Array[] = [];
  for (let offset = 0; offset < operation.length; offset += stride) {
    const body = operation.subarray(offset, offset + stride);
    const frame = new Uint8Array(headerBytes + body.length);
    frame[0] = fragmentTag;
    frame.set(id, 1);
    const fields = new DataView(frame.buffer);
    fields.setUint32(lengthOffset, operation.length);
    fields.setUint16(indexOffset, frames.length);
    frame.set(body, headerBytes);
    frames.push(frame);
  }
  return frames;
}

interface PartialOperation {
  readonly length: number;
  readonly parts: Map<number, Uint8Array>;
  expires: bigint;
}

/** Reassemble only authenticated carrier plaintexts from this store. The
 * original operation still has to pass its canonical, signature and lifetime checks. */
export class CarrierFragmentReader {
  readonly #partial = new Map<string, PartialOperation>();

  read(
    frame: Uint8Array,
    sizeClass: DeliverySizeClassV1,
    window: bigint,
  ): Uint8Array | null {
    const capacity = carrierPayloadCapacity(sizeClass.fixedCarrierObjectBytes);
    if (frame.length === 0 || frame.length > capacity) return null;
    if (frame[0] !== fragmentTag) return frame;
    if (frame.length <= headerBytes) return null;
    const fields = new DataView(
      frame.buffer,
      frame.byteOffset,
      frame.byteLength,
    );
    const length = fields.getUint32(lengthOffset);
    const index = fields.getUint16(indexOffset);
    const stride = capacity - headerBytes;
    const count = Math.ceil(length / stride);
    if (
      length <= capacity ||
      length > originalCapacity(sizeClass) ||
      index >= count ||
      frame.length !== headerBytes + Math.min(stride, length - index * stride)
    )
      return null;
    for (const [key, pending] of this.#partial) {
      if (pending.expires < window) this.#partial.delete(key);
    }
    const key = sizeClass.id + ":" + frame.subarray(1, lengthOffset).join(".");
    let pending = this.#partial.get(key);
    const expires = window + BigInt(2 * count + 8);
    if (!pending) {
      if (this.#partial.size >= maxIncompletePerStore) {
        const oldest = this.#partial.keys().next();
        if (!oldest.done) this.#partial.delete(oldest.value);
      }
      pending = { length, parts: new Map(), expires };
      this.#partial.set(key, pending);
    }
    if (pending.length !== length || pending.parts.has(index)) return null;
    pending.parts.set(index, frame.subarray(headerBytes));
    if (expires > pending.expires) pending.expires = expires;
    if (pending.parts.size !== count) return null;
    this.#partial.delete(key);
    const operation = new Uint8Array(length);
    for (const [i, part] of pending.parts) operation.set(part, i * stride);
    return operation;
  }
}
