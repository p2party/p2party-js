import {
  array,
  decodeCanonical,
  encodeCanonical,
  varBytes,
} from "../canonicalSchema";

/** Transport envelope only. Each element is still verified under its original signed wire schema. */
export const WINDOW_READ_HEADER = "x-p2party-window-read";
export const WINDOW_READ_MAX_BYTES = 1 << 20;
const parts = array(varBytes(WINDOW_READ_MAX_BYTES), 256, "sequence");

export function encodeWindowRead(answers: readonly Uint8Array[]) {
  const size = 2 + answers.reduce((sum, bytes) => sum + 4 + bytes.length, 0);
  if (size > WINDOW_READ_MAX_BYTES)
    throw Error("Window read exceeds its transport limit");
  return encodeCanonical(parts, answers, "windowRead");
}

export function decodeWindowRead(bytes: Uint8Array, count: number) {
  if (bytes.length > WINDOW_READ_MAX_BYTES)
    throw Error("Window read exceeds its transport limit");
  const answers = decodeCanonical(parts, bytes, "windowRead") as Uint8Array[];
  if (answers.length !== count) throw Error("Incomplete window read");
  return answers;
}

/** A store or HTTP intermediary can omit Content-Length. Bound the decoded body as it arrives. */
export async function boundedWindowBytes(
  response: Response,
  limit: number,
  onBytes?: (bytes: number) => void,
) {
  const reader = response.body?.getReader();
  if (!reader) throw Error("Missing window body");
  const fragments: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      onBytes?.(value.byteLength);
      if (size > limit) {
        void reader.cancel().catch(() => undefined);
        throw Error("Window body exceeds limit");
      }
      fragments.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (fragments.length === 1) return fragments[0];
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const fragment of fragments) {
    bytes.set(fragment, offset);
    offset += fragment.length;
  }
  return bytes;
}
