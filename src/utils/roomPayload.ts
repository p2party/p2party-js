import { hashFileStreaming } from "../cryptography/hashStream";
import {
  randomBytesToString,
  randomNumberInRange,
} from "../cryptography/utils";
import type { LibCrypto } from "../cryptography/libcrypto";
import {
  CHUNK_LEN,
  CHUNK_SIZE_FLOOR,
  MAX_MESSAGE_SIZE,
  NAMED_PREKEY_START_BYTES,
} from "./constants";
import { getMessageType } from "./messageTypes";
import { serializeMetadata } from "./metadata";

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
 * Real bytes in every cell but the last. Receivers place chunk i at
 * i × this size and require it of every non-final chunk (receiveManifest.ts),
 * so it must be one size for the whole message, small enough for a named
 * message's shorter first cell.
 */
const uniformRealBytes = (
  chunkSize: number,
  percentageFilledChunk: number,
  namedFirstCell: boolean,
): number =>
  Math.min(
    Math.ceil(chunkSize * percentageFilledChunk),
    cellCapacity(0, chunkSize, namedFirstCell),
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

  const realChunks = Math.ceil(
    totalSize /
      uniformRealBytes(chunkSize, percentageFilledChunk, namedFirstCell),
  );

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
    // One real size for every cell but the last, so the receiver's uniform
    // layout holds; each cell's random offset keeps its data inside the
    // cell's own capacity (the first cell's zero capsule tail stays zero).
    const maxBytesToCopy = uniformRealBytes(
      chunkSize,
      percentageFilledChunk,
      namedFirstCell,
    );
    for (let i = 0; i < totalChunks; i++) {
      if (signal.aborted) break;

      const capacity = cellCapacity(i, chunkSize, namedFirstCell);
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
