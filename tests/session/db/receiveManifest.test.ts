import { describe, expect, test } from "bun:test";

import {
  advanceReceiveManifest,
  buildReceiveManifest,
  EMPTY_RECEIVE_MANIFEST,
  isCurrentReceiveManifest,
  ReceiveChunkRejectedError,
  receiveChunkLength,
  receiveChunkOffset,
  receiveProgress,
  type ReceiveManifest,
} from "../../../src/session/db/receiveManifest";

// Deterministic PRNG so a failure reproduces.
const prng = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};

type Outcome =
  { ok: true; savedSize: number; complete: boolean } | { ok: false };

const attempt = (fn: () => ReceiveManifest, totalSize: number) => {
  try {
    const manifest = fn();
    return {
      outcome: { ok: true, ...receiveProgress(manifest, totalSize) } as Outcome,
      manifest,
    };
  } catch (error) {
    expect(error).toBeInstanceOf(ReceiveChunkRejectedError);
    return { outcome: { ok: false } as Outcome, manifest: undefined };
  }
};

/** Real length of chunk `index` in the layout (first, uniform), or 0. */
const lengthIn = (
  totalSize: number,
  first: number,
  uniform: number,
  index: number,
): number => {
  if (first >= totalSize) return index === 0 ? first : 0;
  if (index === 0) return first;
  const last = Math.ceil((totalSize - first) / uniform);
  if (index < last) return uniform;
  return index === last ? totalSize - first - (last - 1) * uniform : 0;
};

/** Brute force: does any layout with first <= uniform hold every record? */
const someLayoutHolds = (
  records: ReadonlyArray<{ chunkIndex: number; realLen: number }>,
  totalSize: number,
): boolean => {
  for (let first = 1; first <= totalSize; first++)
    for (
      let uniform = first;
      uniform <= (first === totalSize ? first : totalSize);
      uniform++
    )
      if (
        records.every(
          ({ chunkIndex, realLen }) =>
            lengthIn(totalSize, first, uniform, chunkIndex) === realLen,
        )
      )
        return true;
  return false;
};

describe("incremental receive manifest", () => {
  test("agrees with full validation, and full validation with every possible layout, on every insert", () => {
    const random = prng(0xa5);
    let accepted = 0;
    let rejected = 0;
    let completed = 0;
    let distinctFirst = 0;
    for (let run = 0; run < 6_000; run++) {
      const totalSize = 1 + Math.floor(random() * 40);
      // Half the layouts have a shorter first chunk, as named messages do.
      const uniform = 1 + Math.floor(random() * totalSize);
      const first =
        random() < 0.5 ? uniform : 1 + Math.floor(random() * uniform);
      const count =
        first >= totalSize ? 1 : 1 + Math.ceil((totalSize - first) / uniform);
      const canonical = (index: number) =>
        lengthIn(totalSize, Math.min(first, totalSize), uniform, index);
      const held: Array<{ chunkIndex: number; realLen: number }> = [];
      let manifest: ReceiveManifest = { ...EMPTY_RECEIVE_MANIFEST };
      for (let step = 0; step < 14; step++) {
        // Mostly canonical chunks, sometimes a wrong length or index.
        const chunkIndex =
          random() < 0.85
            ? Math.floor(random() * count)
            : Math.floor(random() * totalSize);
        const realLen =
          random() < 0.85 && canonical(chunkIndex) > 0
            ? canonical(chunkIndex)
            : 1 + Math.floor(random() * totalSize);
        if (held.some((record) => record.chunkIndex === chunkIndex)) continue;

        const candidate = { chunkIndex, realLen };
        const full = attempt(
          () => buildReceiveManifest([...held, candidate], totalSize),
          totalSize,
        );
        expect(full.outcome.ok).toBe(
          someLayoutHolds([...held, candidate], totalSize),
        );
        const incremental = attempt(
          () =>
            advanceReceiveManifest(manifest, totalSize, chunkIndex, realLen),
          totalSize,
        );
        expect(incremental.outcome).toEqual(full.outcome);
        if (!incremental.manifest) {
          rejected += 1;
          continue;
        }
        // The running summary equals the one rebuilt from the records, and
        // reads back as current from a row carrying its savedSize.
        expect(incremental.manifest).toEqual(full.manifest!);
        expect(
          isCurrentReceiveManifest(
            incremental.manifest,
            incremental.manifest.savedSize,
            totalSize,
          ),
        ).toBe(true);
        manifest = incremental.manifest;
        held.push(candidate);
        accepted += 1;
        if (full.outcome.ok && full.outcome.complete) {
          completed += 1;
          if (manifest.firstSize < manifest.uniformSize) distinctFirst += 1;
          // Every chunk lies at its place: offsets are the running sums.
          let offset = 0;
          for (let index = 0; index < manifest.count; index++) {
            expect(receiveChunkOffset(manifest, index)).toBe(offset);
            offset += receiveChunkLength(manifest, totalSize, index);
          }
          expect(offset).toBe(totalSize);
        }
      }
    }
    // The generator exercises every branch, not just one of them.
    expect(accepted).toBeGreaterThan(15_000);
    expect(rejected).toBeGreaterThan(1_000);
    expect(completed).toBeGreaterThan(800);
    expect(distinctFirst).toBeGreaterThan(200);
  });

  test("a chunk that cannot be placed in the layout is refused", () => {
    const zero = advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 10, 0, 5);
    expect(() => advanceReceiveManifest(zero, 10, 2, 5)).toThrow(
      "receive chunk index exceeds canonical manifest",
    );
    // Chunk 1 does not reach the end, so it is a full chunk: shorter than
    // the first one is no layout.
    expect(() => advanceReceiveManifest(zero, 10, 1, 4)).toThrow(
      "receive chunk length conflicts with manifest",
    );
    // A first chunk longer than the uniform size.
    const named = advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 20, 0, 6);
    expect(() => advanceReceiveManifest(named, 20, 1, 5)).toThrow(
      "receive chunk length conflicts with manifest",
    );
    // A lone non-zero chunk carrying every byte cannot be the whole message.
    expect(() =>
      advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 10, 1, 10),
    ).toThrow("receive chunk index exceeds canonical manifest");
  });

  test("a shorter first chunk: later chunks are placed once both sizes are known", () => {
    // 41,306 + 2 x 55,721 + 10 bytes, the named-room layout at 90% fill.
    const total = 41_306 + 2 * 55_721 + 10;
    let manifest = advanceReceiveManifest(
      EMPTY_RECEIVE_MANIFEST,
      total,
      2,
      55_721,
    );
    // Without chunk 0 nothing but chunk 0 has a place yet.
    expect(receiveChunkOffset(manifest, 2)).toBe(-1);
    expect(receiveChunkOffset(manifest, 0)).toBe(0);
    manifest = advanceReceiveManifest(manifest, total, 3, 10);
    expect(manifest.uniformSize).toBe(55_721);
    expect(receiveChunkOffset(manifest, 3)).toBe(-1);
    manifest = advanceReceiveManifest(manifest, total, 0, 41_306);
    expect(receiveChunkOffset(manifest, 1)).toBe(41_306);
    expect(receiveChunkOffset(manifest, 3)).toBe(41_306 + 2 * 55_721);
    manifest = advanceReceiveManifest(manifest, total, 1, 55_721);
    expect(receiveProgress(manifest, total)).toEqual({
      savedSize: total,
      complete: true,
    });
    // A short chunk without chunk 0 is the last one and fixes the first size.
    const tail = advanceReceiveManifest(
      advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, total, 1, 55_721),
      total,
      3,
      10,
    );
    expect(() => advanceReceiveManifest(tail, total, 0, 41_305)).toThrow(
      "receive chunk length conflicts with manifest",
    );
  });

  test("only a well-formed manifest in step with its row is trusted", () => {
    const manifest = advanceReceiveManifest(
      advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 15, 0, 5),
      15,
      1,
      5,
    );
    expect(isCurrentReceiveManifest(manifest, 10, 15)).toBe(true);
    // Rows without a manifest, or with one from before 0.23.0.
    expect(isCurrentReceiveManifest(undefined, 10, 15)).toBe(false);
    expect(
      isCurrentReceiveManifest(
        { version: 1, count: 2, savedSize: 10, uniformSize: 5 },
        10,
        15,
      ),
    ).toBe(false);
    // The row moved on without it.
    expect(isCurrentReceiveManifest(manifest, 15, 15)).toBe(false);
    for (const broken of [
      { ...manifest, version: 1 },
      { ...manifest, count: -1 },
      { ...manifest, count: 4 },
      { ...manifest, count: 3 },
      { ...manifest, uniformSize: 16 },
      { ...manifest, uniformSize: 1.5 },
      { ...manifest, uniformSize: 4 },
      { ...manifest, firstSize: 6 },
      { ...manifest, lastIndex: 3 },
      { ...manifest, lastRealLen: 4 },
      { ...manifest, lastIndex: 0, lastRealLen: 0 },
    ])
      expect(isCurrentReceiveManifest(broken, 10, 15)).toBe(false);
    const pending = advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 15, 2, 5);
    expect(isCurrentReceiveManifest(pending, 5, 15)).toBe(true);
    // Chunk 0 and chunk 2: only uniform 5 holds both (chunk 2 is the last).
    const fixed = advanceReceiveManifest(
      advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 15, 0, 5),
      15,
      2,
      5,
    );
    expect(fixed.uniformSize).toBe(5);
    expect(isCurrentReceiveManifest(fixed, 10, 15)).toBe(true);
    expect(isCurrentReceiveManifest({ ...fixed, uniformSize: 0 }, 10, 15)).toBe(
      false,
    );
    // Chunk 0 and chunk 2 of 21 bytes: uniform 5 (chunk 2 full) or 11 (chunk
    // 2 the last, after an 11-byte chunk 1) both hold, so the size stays open.
    const open = advanceReceiveManifest(
      advanceReceiveManifest(EMPTY_RECEIVE_MANIFEST, 21, 0, 5),
      21,
      2,
      5,
    );
    expect(open.uniformSize).toBe(0);
    expect(isCurrentReceiveManifest(open, 10, 21)).toBe(true);
  });
});
