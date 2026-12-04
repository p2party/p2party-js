import {
  FRAME_TYPE_PREKEY_CONTROL,
  WIRE_CHUNK_FRAME_LEN,
} from "../utils/constants";

/** type(1) ‖ length(u32 BE). */
export const PREKEY_CONTROL_HEADER_LEN = 5;
/** The largest packet a single scheduled cell can carry. */
export const MAX_PREKEY_CONTROL_PACKET =
  WIRE_CHUNK_FRAME_LEN - PREKEY_CONTROL_HEADER_LEN;

/**
 * Frame one named-prekey control packet. Immediate mode sends it unpadded on
 * the ordered `main` channel; a scheduled-cover room substitutes it into one
 * uniform 65,490-byte cell, zero padded.
 */
export const encodePrekeyControlFrame = (
  packet: Uint8Array,
  scheduled: boolean,
): Uint8Array<ArrayBuffer> => {
  if (packet.length < 1 || packet.length > MAX_PREKEY_CONTROL_PACKET)
    throw new Error("Named prekey control packet does not fit one frame");
  const frame = new Uint8Array(
    scheduled
      ? WIRE_CHUNK_FRAME_LEN
      : PREKEY_CONTROL_HEADER_LEN + packet.length,
  );
  frame[0] = FRAME_TYPE_PREKEY_CONTROL;
  new DataView(frame.buffer).setUint32(1, packet.length);
  frame.set(packet, PREKEY_CONTROL_HEADER_LEN);
  return frame;
};

/**
 * The packet inside one prekey control frame, or null for any frame whose
 * geometry does not match its lane: exact length on `main`, one full cell
 * with canonical zero padding on a cover lane.
 */
export const decodePrekeyControlFrame = (
  frame: Uint8Array,
  scheduled: boolean,
): Uint8Array | null => {
  if (
    frame.length < PREKEY_CONTROL_HEADER_LEN + 1 ||
    frame[0] !== FRAME_TYPE_PREKEY_CONTROL
  )
    return null;
  const length = new DataView(
    frame.buffer,
    frame.byteOffset,
    frame.byteLength,
  ).getUint32(1);
  const end = PREKEY_CONTROL_HEADER_LEN + length;
  if (length < 1 || end > frame.length) return null;
  if (scheduled) {
    if (frame.length !== WIRE_CHUNK_FRAME_LEN) return null;
    for (let i = end; i < frame.length; i++) if (frame[i] !== 0) return null;
  } else if (frame.length !== end) return null;
  return frame.slice(PREKEY_CONTROL_HEADER_LEN, end);
};
