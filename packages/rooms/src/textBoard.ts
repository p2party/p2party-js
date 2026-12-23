import { operatorOrigin } from "./roomOptions";

export const TEXT_BOARD_MAX_BYTES = 524_288;
export const TEXT_BOARD_PAGE = 32;
const MAX_PAGE_BYTES = 1024 * 1024;
const CLEARED_PAGE = 512;
const PROOF_BYTES = 32;
const HEADER_BYTES = 12;
const validSize = (length: number) =>
  length >= 29 && length <= TEXT_BOARD_MAX_BYTES;
const MAX_CURSOR = (1n << 63n) - 1n;
const BINARY = "application/octet-stream";

type Row = { cursor: bigint; cell: Uint8Array<ArrayBuffer> };
type Clearance = { cursor: bigint; commitment: Uint8Array<ArrayBuffer> };

/** Every reader sees the same sequence of opaque cells. Only a position in
 * the public feed goes into the URL. The operator can see IPs, sizes and timing.
 * Even a short page can have a successor. Continue until an empty page. */
export type TextBoard = {
  /** Stable store name for resuming public pagination across reloads. */
  readonly origin?: string;
  post(cell: Uint8Array<ArrayBuffer>, signal: AbortSignal): Promise<void>;
  read(after: bigint, signal: AbortSignal): Promise<Row[]>;
  /** Confirm successful delivery with a one-use proof. */
  ack?(proof: Uint8Array<ArrayBuffer>, signal: AbortSignal): Promise<void>;
  /** Public commitments of cleared copies, for volunteer caches. */
  cleared?(after: bigint, signal: AbortSignal): Promise<Clearance[]>;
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
async function page(
  response: Response,
  after: bigint,
  signal: AbortSignal,
  cleared: boolean,
) {
  const reader = response.body?.getReader();
  if (!reader) return [];
  const cancel = () => void reader.cancel().catch(() => {});
  signal.addEventListener("abort", cancel, { once: true });
  try {
    signal.throwIfAborted();
    const header = new Uint8Array(cleared ? 8 : HEADER_BYTES);
    const limit = cleared ? CLEARED_PAGE : TEXT_BOARD_PAGE;
    const maxBytes = cleared
      ? CLEARED_PAGE * (8 + PROOF_BYTES)
      : MAX_PAGE_BYTES;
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
      if (size > maxBytes) throw Error("Oversized text board page.");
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
          const length = cleared ? PROOF_BYTES : view.getUint32(8);
          if (cursor <= after) throw Error("Invalid text board sequence.");
          if (
            rows.length >= limit ||
            !validSize(length) ||
            size - value.length + offset + length > maxBytes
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

export function createTextBoard(origin: string): Required<TextBoard> {
  if (!operatorOrigin(origin)) throw Error("Invalid text board origin.");
  const url = origin + "/service/text/v1";
  async function send(
    path: string,
    body: Uint8Array<ArrayBuffer>,
    signal: AbortSignal,
  ) {
    const active = deadline(signal);
    const response = await fetch(url + path, {
      ...request,
      method: "POST",
      headers: { "Content-Type": BINARY },
      body,
      signal: active,
    });
    // A replica may still be waiting for the original POST when it answers
    // an acknowledgement with 202. Only 204 completes the operation.
    if (response.status !== 204) {
      void response.body?.cancel().catch(() => {});
      throw Error("Text board did not confirm storage or cleanup.");
    }
    active.throwIfAborted();
  }
  async function read(after: bigint, signal: AbortSignal, cleared = false) {
    if (typeof after !== "bigint" || after < 0n || after > MAX_CURSOR)
      throw Error("Invalid text board cursor.");
    const active = deadline(signal);
    const path = cleared ? "/cleared/" : "/";
    const response = await fetch(url + path + String(after), {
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
    return page(response, after, active, cleared);
  }
  return {
    origin,
    async post(cell, signal) {
      if (!(cell instanceof Uint8Array) || !validSize(cell.length))
        throw Error("Invalid text board cell.");
      return send("", cell, signal);
    },
    read,
    async ack(proof, signal) {
      if (!(proof instanceof Uint8Array) || proof.length !== PROOF_BYTES)
        throw Error("Invalid text board proof.");
      return send("/ack", proof, signal);
    },
    async cleared(after, signal) {
      return (await read(after, signal, true)).map(({ cursor, cell }) => ({
        cursor,
        commitment: cell,
      }));
    },
  };
}
