/**
 * Read a response body of at most `limit` bytes. A server or an HTTP
 * intermediary can omit Content-Length, so the decoded body is bounded as it
 * arrives.
 */
export async function readBoundedBody(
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
