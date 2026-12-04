import { describe, expect, test } from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import {
  planMessageChunkCount,
  planRoomPayload,
  prepareRoomPayload,
} from "../../src/utils/roomPayload";
import { deserializeMetadata } from "../../src/utils/metadata";
import { CHUNK_LEN, NAMED_PREKEY_START_BYTES } from "../../src/utils/constants";

describe("named-room payload planning", () => {
  test("one real size for every cell but the last, inside the first cell's capacity", async () => {
    const module = await loadTestModule();
    const firstCapacity = CHUNK_LEN - NAMED_PREKEY_START_BYTES;
    for (const [totalSize, percentage] of [
      [20, 0.9],
      [45_895, 0.9],
      [45_896, 0.9],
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
      const uniform = Math.min(
        Math.ceil(CHUNK_LEN * percentage),
        firstCapacity,
      );
      expect(plan.totalChunks).toBe(Math.ceil(totalSize / uniform));
      const { cells } = await prepareRoomPayload(
        plan,
        module,
        new AbortController().signal,
      );
      const lengths: number[] = [];
      const joined: number[] = [];
      for await (const cell of cells()) {
        const { chunkStartIndex, chunkEndIndex } = deserializeMetadata(
          cell.metadata,
        );
        lengths.push(chunkEndIndex - chunkStartIndex);
        joined.push(...cell.data.subarray(chunkStartIndex, chunkEndIndex));
        if (cell.index === 0) {
          // The capsule's place stays canonical zero padding.
          expect(chunkEndIndex).toBeLessThanOrEqual(firstCapacity);
          expect(cell.data.subarray(firstCapacity).some(Boolean)).toBe(false);
        }
        expect(chunkEndIndex).toBeLessThanOrEqual(CHUNK_LEN);
      }
      expect(lengths.slice(0, -1).every((length) => length === uniform)).toBe(
        true,
      );
      expect(Buffer.from(joined).equals(Buffer.from(bytes))).toBe(true);
    }
    // Store-free planning (no capsule) keeps its full cells.
    expect(planMessageChunkCount(1 << 20, 1, CHUNK_LEN, 0.9)).toBe(19);
    expect(planMessageChunkCount(1 << 20, 1, CHUNK_LEN, 0.9, true)).toBe(23);
  }, 60_000);
});
