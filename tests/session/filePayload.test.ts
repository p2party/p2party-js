import { describe, expect, test } from "bun:test";

import { loadTestModule } from "../../src/crypto/testModule";
import {
  advanceReceiveManifest,
  EMPTY_RECEIVE_MANIFEST,
  receiveChunkOffset,
  receiveProgress,
} from "../../src/session/db/receiveManifest";
import {
  planMessageChunkCount,
  planRoomPayload,
  prepareRoomPayload,
} from "../../src/session/filePayload";
import { deserializeMetadata } from "../../src/protocol/metadata";
import { CHUNK_LEN, NAMED_PREKEY_START_BYTES } from "../../src/protocol/wire";

describe("named-room payload planning", () => {
  test("a shorter first cell beside the capsule, full cells after it, a random start in each", async () => {
    const module = await loadTestModule();
    const firstCapacity = CHUNK_LEN - NAMED_PREKEY_START_BYTES;
    for (const [totalSize, percentage] of [
      [20, 0.9],
      [41_306, 0.9],
      [41_307, 0.9],
      [41_306 + 55_721, 0.9],
      [300 * 1024, 0.9],
      [1_200_000, 0.5],
    ] as const) {
      const bytes = Uint8Array.from({ length: totalSize }, (_, k) => k & 0xff);
      const plan = await planRoomPayload(
        new File([bytes], "f.bin"),
        1,
        CHUNK_LEN,
        percentage,
        true,
      );
      const first = Math.ceil(firstCapacity * percentage);
      const uniform = Math.ceil(CHUNK_LEN * percentage);
      expect(plan.totalChunks).toBe(
        1 + Math.ceil(Math.max(0, totalSize - first) / uniform),
      );
      const { cells } = await prepareRoomPayload(
        plan,
        module,
        new AbortController().signal,
      );
      const lengths: number[] = [];
      const joined: number[] = [];
      let manifest = EMPTY_RECEIVE_MANIFEST;
      for await (const cell of cells()) {
        const { chunkStartIndex, chunkEndIndex } = deserializeMetadata(
          cell.metadata,
        );
        const length = chunkEndIndex - chunkStartIndex;
        lengths.push(length);
        joined.push(...cell.data.subarray(chunkStartIndex, chunkEndIndex));
        const capacity = cell.index === 0 ? firstCapacity : CHUNK_LEN;
        // Each cell's data starts at random within its own unfilled share.
        expect(chunkStartIndex).toBeLessThanOrEqual(
          capacity - (cell.index === 0 ? first : uniform),
        );
        expect(chunkEndIndex).toBeLessThanOrEqual(capacity);
        if (cell.index === 0)
          // The capsule's place stays canonical zero padding.
          expect(cell.data.subarray(firstCapacity).some(Boolean)).toBe(false);
        // The receiver's manifest accepts the cell and places it where the
        // bytes before it end.
        manifest = advanceReceiveManifest(
          manifest,
          totalSize,
          cell.index,
          length,
        );
        expect(receiveChunkOffset(manifest, cell.index)).toBe(
          joined.length - length,
        );
      }
      expect(receiveProgress(manifest, totalSize).complete).toBe(true);
      expect(lengths[0]).toBe(Math.min(first, totalSize));
      expect(lengths.slice(1, -1).every((length) => length === uniform)).toBe(
        true,
      );
      expect(Buffer.from(joined).equals(Buffer.from(bytes))).toBe(true);
    }
    // Full cells after the first: a 1 MiB file takes 20 cells at 90% fill
    // (0.22.0 capped every cell at the first cell's capacity: 23).
    expect(planMessageChunkCount(1 << 20, 1, CHUNK_LEN, 0.9, true)).toBe(20);
    // Store-free planning (no capsule) keeps one size for every cell.
    expect(planMessageChunkCount(1 << 20, 1, CHUNK_LEN, 0.9)).toBe(19);
  }, 60_000);
});
