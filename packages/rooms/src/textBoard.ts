import { operatorOrigin } from "./roomOptions";

export const TEXT_BOARD_MAX_BYTES = 524_288;
export const TEXT_BOARD_PAGE = 32;
const MAX_PAGE_BYTES = 1024 * 1024;
const HEADER_BYTES = 12;
const validSize = (length: number) =>
  length >= 29 && length <= TEXT_BOARD_MAX_BYTES;
const MAX_CURSOR = (1n << 63n) - 1n;
const BINARY = "application/octet-stream";

type Row = { cursor: bigint; cell: Uint8Array<ArrayBuffer> };

/** Every reader sees the same sequence of opaque cells. Only a position in
 * the public feed goes into the URL. The operator can see IPs, sizes and timing.
 * Even a short page can have a successor. Continue until an empty page. */
export type TextBoard = {
  /** Stable store name for resuming public pagination across reloads. */
  readonly origin?: string;
  post(cell: Uint8Array<ArrayBuffer>, signal: AbortSignal): Promise<void>;
  read(after: bigint, signal: AbortSignal): Promise<Row[]>;
};

const request = {
  cache: "no-store",
  credentials: "omit",
  redirect: "error",
  referrerPolicy: "no-referrer",
} as const;

function deadline(signal: AbortSignal) {
  signal.throwIfAborted();
  return AbortSignal.any([signal, AbortSignal.timeout(10_000)]);
}

/** Bound the decoded bytes even for compressed or chunked responses. */
async function page(response: Response, after: bigint, signal: AbortSignal) {
  const reader = response.body?.getReader();
  if (!reader) return [];
  const cancel = () => void reader.cancel().catch(() => {});
  signal.addEventListener("abort", cancel, { once: true });
  try {
    const header = new Uint8Array(HEADER_BYTES);
    const view = new DataView(header.buffer);
    const rows: Row[] = [];
    let target = header;
    let filled = 0;
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      size += value.length;
      if (size > MAX_PAGE_BYTES) throw Error("Oversized text board page.");
      // Both the big-endian header and its cell can cross chunk boundaries.
      for (let offset = 0; offset < value.length;) {
        const n = Math.min(value.length - offset, target.length - filled);
        target.set(value.subarray(offset, offset + n), filled);
        filled += n;
        offset += n;
        if (filled < target.length) continue;
        filled = 0;
        if (target === header) {
          const cursor = view.getBigInt64(0);
          const length = view.getUint32(8);
          if (cursor <= after) throw Error("Invalid text board sequence.");
          if (
            rows.length >= TEXT_BOARD_PAGE ||
            !validSize(length) ||
            size - value.length + offset + length > MAX_PAGE_BYTES
          )
            throw Error("Invalid text board row.");
          after = cursor;
          target = new Uint8Array(length);
        } else {
          rows.push({ cursor: after, cell: target });
          target = header;
        }
      }
    }
    if (filled || target !== header) throw Error("Truncated text board row.");
    return rows;
  } catch (error) {
    cancel();
    throw error;
  } finally {
    signal.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
}

export function createTextBoard(origin: string): TextBoard {
  if (!operatorOrigin(origin)) throw Error("Invalid text board origin.");
  const url = origin + "/service/text/v1";
  return {
    origin,
    async post(cell, signal) {
      if (!(cell instanceof Uint8Array) || !validSize(cell.length))
        throw Error("Invalid text board cell.");
      const active = deadline(signal);
      const response = await fetch(url, {
        ...request,
        method: "POST",
        headers: { "Content-Type": BINARY },
        body: cell,
        signal: active,
      });
      if (response.status !== 204) {
        void response.body?.cancel().catch(() => {});
        throw Error("Text board did not confirm storage.");
      }
      active.throwIfAborted();
    },
    async read(after, signal) {
      if (typeof after !== "bigint" || after < 0n || after > MAX_CURSOR)
        throw Error("Invalid text board cursor.");
      const active = deadline(signal);
      const response = await fetch(url + "/" + String(after), {
        ...request,
        method: "GET",
        signal: active,
      });
      if (
        response.status !== 200 ||
        response.headers.get("content-type")?.toLowerCase() !== BINARY
      ) {
        void response.body?.cancel().catch(() => {});
        throw Error("Invalid text board response.");
      }
      active.throwIfAborted();
      return page(response, after, active);
    },
  };
}
