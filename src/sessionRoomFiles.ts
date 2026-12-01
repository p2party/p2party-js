import type { LibCrypto } from "./cryptography/libcrypto";
import { hashFileStreaming } from "./cryptography/hashStream";
import {
  advanceReceiveManifest,
  EMPTY_RECEIVE_MANIFEST,
  receiveProgress,
} from "./db/receiveManifest";
import { realRoomChunkSize } from "./utils/chunkBounds";
import { CHUNK_LEN, METADATA_LEN } from "./utils/constants";
import { getMimeType, MessageType } from "./utils/messageTypes";
import {
  assertMetadataV1,
  deserializeMetadata,
  type Metadata,
} from "./utils/metadata";
import { planRoomPayload, prepareRoomPayload } from "./utils/roomPayload";
import { uint8ArraysAreEqual } from "./utils/uint8array";

const cellBytes = METADATA_LEN + CHUNK_LEN;
// Several standard SDK cells can share one authenticated carrier write and receipt.
const cellsPerWrite = 8;
export const MAX_ROOM_FILE_WRITE = cellsPerWrite * cellBytes;
export interface RoomFileProgress {
  filename: string;
  mimeType: string;
  savedSize: number;
  totalSize: number;
  file?: File;
}

/** The carrier authenticates, orders and deduplicates writes. The SDK owns the
 * same v1 file cells, receive geometry and SHA-512 used by named rooms. A
 * receiver belongs to one sender and transfer. It holds browser-managed Blobs. */
export function roomFileCodec(module: LibCrypto) {
  return {
    async *encode(file: File, signal: AbortSignal) {
      const plan = await planRoomPayload(file);
      const { cells } = await prepareRoomPayload(plan, module, signal);
      let write = new Uint8Array(0),
        used = 0;
      for await (const cell of cells()) {
        if (!used)
          write = new Uint8Array(
            Math.min(cellsPerWrite, plan.totalChunks - cell.index) * cellBytes,
          );
        write.set(cell.metadata, used);
        write.set(cell.data, used + METADATA_LEN);
        used += cellBytes;
        if (used === write.length) {
          yield { bytes: write, sentSize: cell.sentSize };
          used = 0;
        }
      }
      signal.throwIfAborted();
    },
    receiver() {
      let first: Metadata | undefined;
      let manifest = EMPTY_RECEIVE_MANIFEST;
      const parts: Blob[] = [];
      let finished = false;
      return async (
        write: Uint8Array<ArrayBuffer>,
        signal: AbortSignal,
      ): Promise<RoomFileProgress> => {
        signal.throwIfAborted();
        if (
          finished ||
          !write.length ||
          write.length > MAX_ROOM_FILE_WRITE ||
          write.length % cellBytes
        )
          throw Error("Invalid room file write.");
        // Validate the entire write before committing any of its cells.
        let next = manifest,
          info = first;
        const added: BlobPart[] = [];
        for (let offset = 0; offset < write.length; offset += cellBytes) {
          const meta = deserializeMetadata(
            write.subarray(offset, offset + METADATA_LEN),
          );
          assertMetadataV1(meta);
          const size = realRoomChunkSize(meta, CHUNK_LEN);
          if (
            !size ||
            meta.chunkIndex !== next.count ||
            meta.messageType === MessageType.Text
          )
            throw Error("Unexpected room file cell.");
          if (
            info &&
            (meta.totalSize !== info.totalSize ||
              meta.messageType !== info.messageType ||
              meta.name !== info.name ||
              meta.date.getTime() !== info.date.getTime() ||
              !(await uint8ArraysAreEqual(meta.hash, info.hash)))
          )
            throw Error("The file changed during delivery.");
          info ??= meta;
          next = advanceReceiveManifest(
            next,
            meta.totalSize,
            meta.chunkIndex,
            size,
          );
          const data = offset + METADATA_LEN;
          added.push(
            write.subarray(
              data + meta.chunkStartIndex,
              data + meta.chunkEndIndex,
            ),
          );
        }
        const { name: filename, messageType, totalSize, date, hash } = info!;
        const { complete, savedSize } = receiveProgress(next, totalSize);
        const part = new Blob(added);
        let file: File | undefined;
        if (complete) {
          // The declared type is metadata. Give untrusted file bytes an inert
          // type. Callers may select an allowlisted inline viewer themselves.
          file = new File([...parts, part], filename, {
            type: "application/octet-stream",
            lastModified: date.getTime(),
          });
          if (
            !(await uint8ArraysAreEqual(
              hash,
              await hashFileStreaming(file, module, signal),
            ))
          )
            throw Error("Received file failed SHA-512 verification.");
          signal.throwIfAborted();
          finished = true;
          parts.length = 0;
        } else parts.push(part);
        first = info;
        manifest = next;
        return {
          filename,
          mimeType: getMimeType(messageType),
          savedSize,
          totalSize,
          file,
        };
      };
    },
  };
}
