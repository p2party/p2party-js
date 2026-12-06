import { hashFileStreaming } from "../crypto/hashStream";
import {
  randomBytesToString,
  randomNumberInRange,
} from "../crypto/utils";
import type { LibCrypto } from "../crypto/libcrypto";
import {
  CHUNK_LEN,
  CHUNK_SIZE_FLOOR,
  MAX_MESSAGE_SIZE,
  NAMED_PREKEY_START_BYTES,
} from "../protocol/wire";
import { getMessageType } from "../protocol/messageTypes";
import { serializeMetadata } from "../protocol/metadata";

/**
 * Usable bytes of a cell. A named message's first cell keeps its last
 * NAMED_PREKEY_START_BYTES as zero padding: that is where each recipient's
 * sealed prekey capsule travels, outside the common Merkle leaf.
 */
const cellCapacity = (
  index: number,
  chunkSize: number,
  namedFirstCell: boolean,
): number =>
  namedFirstCell && index === 0
    ? Math.min(chunkSize, CHUNK_LEN - NAMED_PREKEY_START_BYTES)
    : chunkSize;

/**
 * Real bytes of a cell: the first cell's share of its own capacity, and the
 * same share of the full cell for every cell between the first and the last.
 * Receivers lay the file out as chunk 0, then uniform chunks, then the
 * remainder (receiveManifest.ts), so a named message's shorter first cell no
 * longer caps the others. Every cell keeps the unfilled share of its capacity
 * for a random start.
 */
const realBytes = (
  index: number,
  chunkSize: number,
  percentageFilledChunk: number,
  namedFirstCell: boolean,
): number =>
  Math.ceil(
    cellCapacity(index, chunkSize, namedFirstCell) * percentageFilledChunk,
  );

export const planMessageChunkCount = (
  totalSize: number,
  minChunks = 1,
  chunkSize = CHUNK_LEN,
  percentageFilledChunk = 0.9,
  namedFirstCell = false,
): number => {
  if (minChunks < 1) throw new Error("Need at least one chunk.");
  if (percentageFilledChunk < 0.0001 || percentageFilledChunk > 0.99)
    throw new Error(
      "Percentage of useful data in chunk should be in (0, 0.99].",
    );
  if (chunkSize > CHUNK_LEN || chunkSize <= CHUNK_SIZE_FLOOR)
    throw new Error(
      `Chunk length needs to be between ${String(CHUNK_SIZE_FLOOR)} and ${String(CHUNK_LEN)}`,
    );
  if (!Number.isSafeInteger(totalSize) || totalSize < 1)
    throw new Error("No data to split in chunks");
  if (totalSize > MAX_MESSAGE_SIZE)
    throw new Error(
      `Message exceeds the ${String(MAX_MESSAGE_SIZE)} byte protocol limit`,
    );

  const first = realBytes(0, chunkSize, percentageFilledChunk, namedFirstCell);
  const uniform = realBytes(1, chunkSize, percentageFilledChunk, false);
  const realChunks = 1 + Math.ceil(Math.max(0, totalSize - first) / uniform);

  return Math.max(minChunks, realChunks);
};

/** Shape and padded cells used by both durable and peer-coordinated room delivery. */
export async function planRoomPayload(
  message: string | File,
  minChunks = 1,
  chunkSize = CHUNK_LEN,
  percentageFilledChunk = 0.9,
  namedFirstCell = false,
) {
  const messageType = getMessageType(message);
  const name =
    typeof message === "string"
      ? await randomBytesToString(256)
      : message.name.substring(0, 255);

  const file =
    typeof message === "string" ? new TextEncoder().encode(message) : message;

  const totalSize = file instanceof Uint8Array ? file.byteLength : file.size;
  const totalChunks = planMessageChunkCount(
    totalSize,
    minChunks,
    chunkSize,
    percentageFilledChunk,
    namedFirstCell,
  );
  return {
    file,
    name,
    totalSize,
    messageType,
    totalChunks,
    chunkSize,
    percentageFilledChunk,
    namedFirstCell,
  };
}

export async function prepareRoomPayload(
  plan: Awaited<ReturnType<typeof planRoomPayload>>,
  merkleModule: LibCrypto,
  signal: AbortSignal,
  metadataSchemaVersion = 1,
) {
  const {
    file,
    name,
    messageType,
    totalSize,
    totalChunks,
    chunkSize,
    percentageFilledChunk,
    namedFirstCell,
  } = plan;
  const date = new Date();

  // Hash the full content. A string is already in memory (crypto.subtle). A File
  // is streamed from disk through the WASM incremental SHA-512 (hashFileStreaming)
  // so the whole file is never resident — this is what makes arbitrarily large
  // files sendable. Both produce plain SHA-512, so the value is unchanged.
  let sha512: Uint8Array;
  if (signal.aborted)
    throw signal.reason instanceof Error
      ? signal.reason
      : new Error("Message transfer cancelled");
  if (file instanceof Uint8Array) {
    const hashArrayBuffer = await globalThis.crypto.subtle.digest(
      "SHA-512",
      file.buffer as ArrayBuffer,
    );
    sha512 = new Uint8Array(hashArrayBuffer);
  } else {
    sha512 = await hashFileStreaming(file, merkleModule, signal);
  }
  if (signal.aborted)
    throw signal.reason instanceof Error
      ? signal.reason
      : new Error("Message transfer cancelled");
  const m = {
    schemaVersion: metadataSchemaVersion,
    messageType,
    hash: sha512,
    name,
    totalSize,
    date,
  };

  async function* cells() {
    let offset = 0;

    const chunk = new Uint8Array(chunkSize);
    for (let i = 0; i < totalChunks; i++) {
      if (signal.aborted) break;

      // The receiver's layout: chunk 0's own size, then one size for every
      // chunk but the last. The random start keeps each cell's data inside
      // its own capacity (the first cell's zero capsule tail stays zero).
      const capacity = cellCapacity(i, chunkSize, namedFirstCell);
      const maxBytesToCopy = realBytes(
        Math.min(i, 1),
        chunkSize,
        percentageFilledChunk,
        namedFirstCell,
      );
      globalThis.crypto.getRandomValues(chunk.subarray(0, capacity));
      chunk.fill(0, capacity);
      const maxChunkStartIndex = capacity - maxBytesToCopy;
      const chunkStartIndex = await randomNumberInRange(0, maxChunkStartIndex);
      const remainingBytes = totalSize - offset;
      const bytesToCopy = Math.min(Math.max(remainingBytes, 0), maxBytesToCopy);

      let chunkEndIndex = chunkStartIndex + bytesToCopy;

      if (remainingBytes > 0) {
        if (file instanceof Uint8Array) {
          chunk.set(
            file.subarray(offset, offset + bytesToCopy),
            chunkStartIndex,
          );
        } else {
          const buffer = await file
            .slice(offset, offset + bytesToCopy)
            .arrayBuffer();
          if (signal.aborted) break;
          chunk.set(new Uint8Array(buffer), chunkStartIndex);
        }

        offset += bytesToCopy;
      } else {
        const start = chunkEndIndex + totalSize + 1;
        const end = Number.MAX_SAFE_INTEGER - start;
        const r = await randomNumberInRange(start, end);
        chunkEndIndex += r;
      }

      const mSerialized = serializeMetadata({
        ...m,
        chunkStartIndex,
        chunkEndIndex,
        chunkIndex: i,
      });

      yield { index: i, data: chunk, metadata: mSerialized, sentSize: offset };
    }
  }
  return { hash: sha512, date, cells };
}
