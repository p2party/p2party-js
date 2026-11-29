// import { MessageType } from "./messageTypes";
import { MAX_MESSAGE_SIZE, METADATA_LEN } from "./constants";

import { crypto_hash_sha512_BYTES } from "../cryptography/interfaces";

export interface BasicMetadata {
  schemaVersion: number; // 8 bytes
  messageType: number; // MessageType; // 1 byte
  hash: Uint8Array; // 64 bytes, uint8
  totalSize: number; // 8 bytes, number of bytes, max file totalSize 10 GiB
  date: Date; // 8 bytes
  name: string; // 256 bytes, serialized string
  chunkStartIndex: number; // 8 bytes, uint64
  chunkEndIndex: number; // 8 bytes, uint64
}

export interface Metadata extends BasicMetadata {
  chunkIndex: number; // 8 bytes, uint64
}

/**
 * Validate the authenticated metadata profile before any offsets are used or
 * storage is allocated. All numeric wire fields are uint64s; converting a
 * value above 2^53-1 to Number loses precision, so those values fail closed.
 */
export const assertMetadataV1 = (metadata: Metadata): void => {
  if (metadata.schemaVersion !== 1)
    throw new Error("Unsupported metadata schema version");
  if (
    !Number.isSafeInteger(metadata.messageType) ||
    metadata.messageType < 1 ||
    metadata.messageType > 64
  )
    throw new Error("Invalid metadata message type");
  if (metadata.hash.length !== crypto_hash_sha512_BYTES)
    throw new Error("Invalid metadata hash");
  if (
    !Number.isSafeInteger(metadata.totalSize) ||
    metadata.totalSize < 1 ||
    metadata.totalSize > MAX_MESSAGE_SIZE
  )
    throw new Error("Invalid metadata total size");
  if (!Number.isSafeInteger(metadata.date.getTime()))
    throw new Error("Invalid metadata timestamp");
  for (const [name, value] of [
    ["chunkStartIndex", metadata.chunkStartIndex],
    ["chunkEndIndex", metadata.chunkEndIndex],
    ["chunkIndex", metadata.chunkIndex],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 0)
      throw new Error(`Invalid metadata ${name}`);
  }
  if (metadata.chunkEndIndex < metadata.chunkStartIndex)
    throw new Error("Invalid metadata chunk range");
};

export const formatSize = (size: number): string => {
  if (size >= 1 << 30) {
    return (size / (1 << 30)).toFixed(2) + " GB";
  } else if (size >= 1 << 20) {
    return (size / (1 << 20)).toFixed(2) + " MB";
  } else if (size >= 1 << 10) {
    return (size / (1 << 10)).toFixed(2) + " KB";
  } else {
    return String(size) + " bytes";
  }
};

const hashOffset = 9;
const sizeOffset = hashOffset + crypto_hash_sha512_BYTES;
const dateOffset = sizeOffset + 8;
const nameOffset = dateOffset + 8;
const nameLength = 256;
const startOffset = nameOffset + nameLength;
const endOffset = startOffset + 8;
const indexOffset = endOffset + 8;
const nameEncoder = new TextEncoder();
const nameDecoder = new TextDecoder();

export const serializeMetadata = (metadata: Metadata): Uint8Array => {
  const buffer = new Uint8Array(METADATA_LEN);
  const view = new DataView(buffer.buffer);
  view.setBigUint64(0, BigInt(metadata.schemaVersion));
  buffer[8] = metadata.messageType;
  buffer.set(metadata.hash, hashOffset);
  view.setBigUint64(sizeOffset, BigInt(metadata.totalSize));
  view.setBigInt64(dateOffset, BigInt(metadata.date.getTime()));
  const name = buffer.subarray(nameOffset, startOffset);
  const { read, written } = nameEncoder.encodeInto(metadata.name, name);
  if (written < nameLength && read < metadata.name.length) {
    // V1 takes the first 256 encoded bytes, even through a multi-byte scalar.
    const remaining = nameEncoder.encode(metadata.name.slice(read, read + 2));
    name.set(remaining.subarray(0, nameLength - written), written);
  }
  view.setBigUint64(startOffset, BigInt(metadata.chunkStartIndex));
  view.setBigUint64(endOffset, BigInt(metadata.chunkEndIndex));
  view.setBigUint64(indexOffset, BigInt(metadata.chunkIndex));
  return buffer;
};

export const deserializeMetadata = (buffer: Uint8Array): Metadata => {
  if (buffer.length !== METADATA_LEN) {
    throw new Error("Invalid metadata buffer totalSize");
  }

  const view = new DataView(
    buffer.buffer,
    buffer.byteOffset,
    buffer.byteLength,
  );
  let name = nameDecoder.decode(buffer.subarray(nameOffset, startOffset)).replace(/\0+$/, "");
  // Sanitize filename: strip path separators, control chars, and HTML-dangerous chars
  name = name
    .replace(/[/\\]/g, "_") // path separators
    .replace(/[<>:"'|?*]/g, "_") // shell/HTML-dangerous chars
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, ""); // control characters
  return {
    schemaVersion: Number(view.getBigUint64(0)),
    messageType: buffer[8],
    hash: buffer.slice(hashOffset, sizeOffset),
    totalSize: Number(view.getBigUint64(sizeOffset)),
    date: new Date(Number(view.getBigUint64(dateOffset))),
    name,
    chunkStartIndex: Number(view.getBigUint64(startOffset)),
    chunkEndIndex: Number(view.getBigUint64(endOffset)),
    chunkIndex: Number(view.getBigUint64(indexOffset)),
  };
};
