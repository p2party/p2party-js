// One pending send per member. The receive window covers delayed copies
// crossing the relayed and direct routes without growing with chat history.
export const PRIVATE_GROUP_RECEIVE_WIDTH = 64n;
const width = PRIVATE_GROUP_RECEIVE_WIDTH,
  mask = (1n << width) - 1n;
export class PrivateGroupReceiveWindow {
  private highest = 0n;
  private bits = 0n;
  accept(sequence: bigint): "new" | "duplicate" | "stale" {
    if (sequence <= 0n) throw new Error("Invalid group sequence.");
    if (sequence > this.highest) {
      const advance = sequence - this.highest;
      this.bits = advance >= width ? 1n : ((this.bits << advance) | 1n) & mask;
      this.highest = sequence;
      return "new";
    }
    const distance = this.highest - sequence;
    if (distance >= width) return "stale";
    const bit = 1n << distance;
    if (this.bits & bit) return "duplicate";
    this.bits |= bit;
    return "new";
  }
}
export function groupPayload(sequence: bigint, body?: Uint8Array) {
  const out = new Uint8Array(8 + (body?.length ?? 0));
  new DataView(out.buffer).setBigUint64(0, sequence);
  if (body) out.set(body, 8);
  return out;
}
export function groupSequence(body: Uint8Array) {
  if (body.length < 8) throw new Error("Missing message sequence.");
  return new DataView(body.buffer, body.byteOffset, 8).getBigUint64(0);
}
