import { ROLLING_VERSION } from "./rollingGroupProtocol";
import {
  GROUP_ENVELOPE_ADVERT_ENTRY_BYTES,
  GROUP_ENVELOPE_CAPSULE_BYTES,
  GROUP_ENVELOPE_MAX_STOCK,
} from "./groupEnvelopeApi";

export type DynamicFrame = {
  kind: string;
  bytes?: Uint8Array<ArrayBuffer>;
  [key: string]: unknown;
};
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
/** Sealed texts, sealed file writes and prekey advertisements carry binary
 * bodies. Every other record is JSON. */
export const BINARY_GROUP_KINDS: ReadonlySet<string> = new Set([
  "group-text",
  "group-text-key",
  "group-text-copy",
  "group-text-clear",
  "group-call",
  "group-file",
  "group-chunk",
  "group-advert",
  "group-advert-request",
  "group-reseal",
  "group-envelope-key-request",
  "group-envelope-key",
  "group-door",
  "door-admit",
  "door-reply",
]);
// JSON control records begin with "{". Binary records use a zero tag and a
// length-prefixed JSON routing header, followed by the binary body.
export function encodeGroupFrame(frame: DynamicFrame): Uint8Array<ArrayBuffer> {
  const { bytes, ...header } = frame;
  const json = encoder.encode(JSON.stringify(header));
  if (!BINARY_GROUP_KINDS.has(frame.kind)) {
    if (bytes !== undefined) throw Error("Unexpected binary group data.");
    return json;
  }
  if (!bytes) throw Error("Missing binary group data.");
  const output = new Uint8Array(5 + json.length + bytes.length);
  new DataView(output.buffer).setUint32(1, json.length);
  output.set(json, 5);
  output.set(bytes, 5 + json.length);
  return output;
}
export function decodeGroupFrame(data: Uint8Array<ArrayBuffer>): DynamicFrame {
  const binary = data[0] === 0;
  let header = data;
  let body: Uint8Array<ArrayBuffer> | undefined;
  if (binary) {
    if (data.length < 6) throw Error("Incomplete file frame.");
    const end =
      5 +
      new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(1);
    if (end > data.length) throw Error("Incomplete file frame.");
    header = data.subarray(5, end);
    body = data.subarray(end);
  }
  const frame = JSON.parse(decoder.decode(header));
  if (
    !frame ||
    typeof frame !== "object" ||
    Array.isArray(frame) ||
    typeof frame.kind !== "string" ||
    Object.hasOwn(frame, "bytes") ||
    BINARY_GROUP_KINDS.has(frame.kind) !== binary
  )
    throw Error("Invalid group message.");
  if (body) frame.bytes = body;
  return frame;
}

// Each piece of a sealed content record is one SDK cell on the ordered data
// channel, filled to the cell's plaintext capacity (SESSION_CELL_PLAINTEXT_BYTES
// of p2party/session, 61,912 bytes). Every other record travels in the same
// pieces as an unpadded control record under a key the hop session exports.
// Only the current room member count can increase the budget for records
// about that roster. Histories use certificate/vote pages separately.
export const GROUP_PIECE_BYTES = 61_912;
const HEADER = 9;
const BODY = GROUP_PIECE_BYTES - HEADER;
export const GROUP_WIRE_CREDIT = 6;
/** An unpadded control record: tag, u32 sequence, AES-256-GCM piece. */
export const GROUP_WIRE_CONTROL = 7;
export const GROUP_VOTES_PER_PAGE = 48;
export const GROUP_WINDOW = 8;
/** Sealed content: each record fills whole cells, so its size is hidden.
 * Live audio and video (`group-call`) are sealed for their recipient like
 * the rest and travel unpadded: a 65,490-byte cell for every 20 ms of voice
 * costs megabits and the latency of sending them. A reader takes either
 * form of any record, so an earlier release reads these as it read cells. */
export const CELL_GROUP_KINDS: ReadonlySet<string> = new Set([
  "group-text",
  "group-text-key",
  "group-file",
  "group-chunk",
  "group-door",
]);
/** Records in flight before the writer waits for the reader's credit: this
 * many cells, or this many small unpadded pieces (a live call sends fifty a
 * second, and waits out a slow path's round trip). */
export const GROUP_SMALL_PIECE = 4096;
export const GROUP_SMALL_WINDOW = 48;
// A coordinator-bound record holds one envelope capsule per relayed member.
export const groupFrameBudget = (members: number) =>
  2 * 1024 * 1024 +
  GROUP_ENVELOPE_MAX_STOCK * GROUP_ENVELOPE_ADVERT_ENTRY_BYTES +
  (1024 + GROUP_ENVELOPE_CAPSULE_BYTES) * members;
export function* groupPieces(bytes: Uint8Array) {
  for (let offset = 0; offset < bytes.length; offset += BODY) {
    const data = bytes.subarray(offset, offset + BODY),
      piece = new Uint8Array(HEADER + data.length);
    const fields = new DataView(piece.buffer);
    fields.setUint8(0, ROLLING_VERSION);
    fields.setUint32(1, bytes.length);
    fields.setUint32(5, offset);
    piece.set(data, HEADER);
    yield piece;
  }
}
export class GroupAssembler {
  private buffer?: Uint8Array<ArrayBuffer>;
  private offset = 0;
  push(piece: Uint8Array, budget: number): Uint8Array<ArrayBuffer> | undefined {
    if (piece.length <= HEADER || piece.length > GROUP_PIECE_BYTES)
      throw Error("Invalid authenticated group piece.");
    const d = new DataView(piece.buffer, piece.byteOffset, piece.byteLength),
      total = d.getUint32(1),
      offset = d.getUint32(5);
    const body = piece.subarray(HEADER);
    if (
      d.getUint8(0) !== ROLLING_VERSION ||
      total > budget ||
      offset !== this.offset ||
      offset + body.length > total ||
      body.length !== Math.min(total - offset, BODY)
    )
      throw Error("Invalid group framing range.");
    if (offset === 0) this.buffer = new Uint8Array(total);
    if (this.buffer?.byteLength !== total)
      throw Error("Changed group frame length.");
    this.buffer.set(body, offset);
    this.offset += body.length;
    if (this.offset !== total) return;
    const result = this.buffer;
    this.buffer = undefined;
    this.offset = 0;
    return result;
  }
}
/** A local IPv6 candidate cannot reach an IPv4-only guest. When lookup is
 * allowed, skip it only once the description offers a usable IPv4 path. */
export function needsPublicCandidate(sdp: string): boolean {
  return !sdp.split(/\r?\n/).some((line) => {
    if (!line.startsWith("a=candidate:")) return false;
    const fields = line.split(/\s+/);
    if (fields[6] !== "typ") return false;
    const parts = fields[4]?.split(".") ?? [];
    if (
      parts.length !== 4 ||
      parts.some((s) => !/^(?:0|[1-9]\d{0,2})$/.test(s) || Number(s) > 255)
    )
      return false;
    if (fields[7] === "srflx") return true;
    if (fields[7] !== "host") return false;
    const [a, b, c, d] = parts.map(Number);
    // IANA IPv4 Special-Purpose Address Registry. The two anycast addresses
    // in the IETF protocol-assignment block are globally reachable.
    if (a === 192 && b === 0 && c === 0) return d === 9 || d === 10;
    return (
      a > 0 &&
      a < 224 &&
      a !== 10 &&
      a !== 127 &&
      !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) &&
      !(a === 192 && b === 168) &&
      !(a === 192 && b === 0 && c === 2) &&
      !(a === 192 && b === 88 && c === 99) &&
      !(a === 198 && (b === 18 || b === 19)) &&
      !(a === 198 && b === 51 && c === 100) &&
      !(a === 203 && b === 0 && c === 113) &&
      !(a === 100 && b >= 64 && b <= 127)
    );
  });
}
