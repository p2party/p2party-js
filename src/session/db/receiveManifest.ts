import { CHUNK_LEN } from "../../protocol/wire";

/**
 * A received chunk refused for what it claims (bounds, layout, metadata,
 * ownership, cancellation fence), as opposed to a storage fault. The worker
 * rethrows these unchanged; anything else thrown while storing is reported as
 * a typed storage failure.
 */
export class ReceiveChunkRejectedError extends Error {}

/**
 * Running summary of the distinct chunks held for one received transfer. It is
 * kept on the transfer's messageData row and rewritten in the same transaction
 * as every chunk insert, so a new chunk is validated against it in constant
 * time instead of by re-reading every chunk record already held.
 *
 * The layout (since 0.23.0): chunk 0 carries `firstSize` real bytes, every
 * chunk between the first and the last carries `uniformSize`, and the last
 * carries the remainder, 1 to `uniformSize` bytes. `firstSize` is at most
 * `uniformSize`: a named message's first cell sits beside its prekey capsule,
 * so it holds fewer bytes than the others. A transfer of one chunk is chunk 0
 * alone with every byte. Chunk i > 0 starts at firstSize + (i - 1) x
 * uniformSize in the file.
 *
 * Neither size is in the wire metadata; both are learned from the transfer's
 * own chunks. Chunk 0 gives firstSize. The lowest-indexed of two non-zero
 * chunks is not the last, so it gives uniformSize; so does chunk 1 next to
 * chunk 0 when the two do not cover the file. Until then a chunk is accepted
 * only if some layout could hold it.
 *
 * Rows written before 0.23.0 carry a version-1 manifest; it is rebuilt from
 * the chunk records (`buildReceiveManifest`) and persisted with the next
 * insert.
 */
export interface ReceiveManifest {
  version: 2;
  /** Number of distinct chunk indices held. */
  count: number;
  /**
   * Sum of their real lengths. It must equal the row's savedSize: a row
   * rewritten by code that does not maintain the manifest is rebuilt instead.
   */
  savedSize: number;
  /** Chunk 0's real length; 0 while chunk 0 is not held. */
  firstSize: number;
  /** Real bytes of every chunk between the first and the last; 0 while not yet determined. */
  uniformSize: number;
  /** The highest non-zero index held, and its real length; both 0 when none. */
  lastIndex: number;
  lastRealLen: number;
}

export interface ReceiveProgress {
  savedSize: number;
  complete: boolean;
}

export const EMPTY_RECEIVE_MANIFEST: ReceiveManifest = {
  version: 2,
  count: 0,
  savedSize: 0,
  firstSize: 0,
  uniformSize: 0,
  lastIndex: 0,
  lastRealLen: 0,
};

const reject = (message: string): never => {
  throw new ReceiveChunkRejectedError(message);
};

/**
 * Real length of chunk `index` in the layout (first, uniform) over
 * `totalSize` bytes, or 0 when the layout has no such chunk.
 */
const layoutLength = (
  totalSize: number,
  first: number,
  uniform: number,
  index: number,
): number => {
  if (index === 0) return first;
  if (first >= totalSize || uniform <= 0) return 0;
  const last = Math.ceil((totalSize - first) / uniform);
  if (index < last) return uniform;
  if (index === last) return totalSize - first - (last - 1) * uniform;
  return 0;
};

/** A lone chunk i > 0 of length L fits a layout iff totalSize >= 1 + i x L. */
const loneFits = (totalSize: number, index: number, realLen: number) =>
  totalSize >= 1 + index * realLen;

/**
 * The uniform sizes under which chunk 0 and one chunk i >= 2 fit a layout:
 * the chunk is full (uniform = its length, also when it is a last chunk of
 * exactly that length), or it is the last chunk of a layout with a larger
 * uniform size. One candidate fixes the layout; two leave it open.
 */
const uniformCandidates = (
  totalSize: number,
  first: number,
  index: number,
  realLen: number,
): number[] => {
  const candidates: number[] = [];
  if (
    realLen >= first &&
    layoutLength(totalSize, first, realLen, index) === realLen
  )
    candidates.push(realLen);
  const rest = totalSize - first - realLen;
  if (rest > 0 && rest % (index - 1) === 0) {
    const uniform = rest / (index - 1);
    if (uniform > realLen && uniform >= first && uniform <= CHUNK_LEN)
      candidates.push(uniform);
  }
  return candidates;
};

/** The uniform size chunk 0 and one chunk i >= 2 fix, or 0 while open. */
const uniformFromFirstAnd = (
  totalSize: number,
  first: number,
  index: number,
  realLen: number,
): number => {
  const candidates = uniformCandidates(totalSize, first, index, realLen);
  if (!candidates.length) outside();
  return candidates.length === 1 ? candidates[0] : 0;
};

/**
 * Without chunk 0, non-zero chunks under a known uniform size: all full, but
 * possibly the highest. They fit a layout iff some first size in
 * [1, uniform] leaves room: a full highest chunk needs a byte for chunk 0,
 * a short one is the last chunk and fixes the first size.
 */
const tailFits = (
  totalSize: number,
  uniform: number,
  lastIndex: number,
  lastRealLen: number,
): boolean => {
  if (lastRealLen === uniform) return totalSize - lastIndex * uniform >= 1;
  const first = totalSize - (lastIndex - 1) * uniform - lastRealLen;
  return lastRealLen < uniform && first >= 1 && first <= uniform;
};

const conflict = () => reject("receive chunk length conflicts with manifest");
const outside = () => reject("receive chunk index exceeds canonical manifest");

/** Check one chunk against a known layout. */
const assertCanonicalChunk = (
  totalSize: number,
  first: number,
  uniform: number,
  index: number,
  realLen: number,
): void => {
  const expected = layoutLength(totalSize, first, uniform, index);
  if (expected === 0) outside();
  if (expected !== realLen) conflict();
};

/** The uniform size chunk 0 and chunk 1 fix between them. */
const uniformFromFirstTwo = (
  totalSize: number,
  first: number,
  second: number,
): number => (first + second < totalSize ? second : Math.max(first, second));

/**
 * Full validation of a set of held chunk records, and the manifest that
 * describes them. It runs only to rebuild a missing or stale manifest, and it
 * is the reference the incremental `advanceReceiveManifest` must agree with.
 */
export const buildReceiveManifest = (
  records: ReadonlyArray<{ chunkIndex: number; realLen?: number }>,
  totalSize: number,
): ReceiveManifest => {
  const ordered = records
    .map((record) => ({
      chunkIndex: record.chunkIndex,
      realLen: record.realLen ?? 0,
    }))
    .sort((a, b) => a.chunkIndex - b.chunkIndex);
  let savedSize = 0;
  for (let i = 0; i < ordered.length; i++) {
    const record = ordered[i];
    if (
      !Number.isSafeInteger(record.chunkIndex) ||
      record.chunkIndex < 0 ||
      !Number.isSafeInteger(record.realLen) ||
      record.realLen <= 0 ||
      record.realLen > CHUNK_LEN ||
      record.realLen > totalSize ||
      record.chunkIndex >= totalSize ||
      (i > 0 && ordered[i - 1].chunkIndex === record.chunkIndex)
    )
      reject("invalid receive chunk layout");
    savedSize += record.realLen;
    if (!Number.isSafeInteger(savedSize) || savedSize > totalSize)
      reject("receive chunks exceed declared total");
  }

  const first = ordered[0]?.chunkIndex === 0 ? ordered[0].realLen : 0;
  const rest = first ? ordered.slice(1) : ordered;
  const last = rest.at(-1);
  let uniform = 0;
  if (first === totalSize && rest.length) outside();
  if (rest.length >= 2) uniform = rest[0].realLen;
  else if (first && rest.length === 1)
    uniform =
      rest[0].chunkIndex === 1
        ? uniformFromFirstTwo(totalSize, first, rest[0].realLen)
        : uniformFromFirstAnd(
            totalSize,
            first,
            rest[0].chunkIndex,
            rest[0].realLen,
          );

  if (first && uniform) {
    if (first > uniform) conflict();
    for (const record of ordered)
      assertCanonicalChunk(
        totalSize,
        first,
        uniform,
        record.chunkIndex,
        record.realLen,
      );
  } else if (uniform) {
    for (const record of rest.slice(0, -1))
      if (record.realLen !== uniform) conflict();
    if (last!.realLen > uniform) conflict();
    if (!tailFits(totalSize, uniform, last!.chunkIndex, last!.realLen))
      outside();
  } else if (last && !first) {
    // One non-zero chunk alone. (Beside chunk 0 it was checked above.)
    if (!loneFits(totalSize, last.chunkIndex, last.realLen)) outside();
  }

  const manifest: ReceiveManifest = {
    version: 2,
    count: ordered.length,
    savedSize,
    firstSize: first,
    uniformSize: uniform,
    lastIndex: last?.chunkIndex ?? 0,
    lastRealLen: last?.realLen ?? 0,
  };
  receiveProgress(manifest, totalSize);
  return manifest;
};

/**
 * The manifest after adding one chunk index not yet held. Throws
 * ReceiveChunkRejectedError exactly when `buildReceiveManifest` over the held
 * records plus this one would, and otherwise returns the same manifest;
 * constant time and no record reads.
 *
 * The chunk's own bounds (safe integers, realLen <= CHUNK_LEN and <= totalSize,
 * chunkIndex < totalSize) are the caller's entry check.
 */
export const advanceReceiveManifest = (
  manifest: ReceiveManifest,
  totalSize: number,
  chunkIndex: number,
  realLen: number,
): ReceiveManifest => {
  const savedSize = manifest.savedSize + realLen;
  if (!Number.isSafeInteger(savedSize) || savedSize > totalSize)
    reject("receive chunks exceed declared total");
  let { firstSize: first, uniformSize: uniform } = manifest;
  let { lastIndex, lastRealLen } = manifest;
  const nonZero = manifest.count - (first ? 1 : 0);

  if (chunkIndex === 0) {
    first = realLen;
    if (first === totalSize) {
      if (nonZero) outside();
    } else if (uniform) {
      // Every non-zero chunk held is full but possibly the highest, and the
      // highest index lies inside the layout this first size makes.
      if (first > uniform) conflict();
      assertCanonicalChunk(totalSize, first, uniform, lastIndex, lastRealLen);
    } else if (nonZero && lastIndex === 1) {
      uniform = uniformFromFirstTwo(totalSize, first, lastRealLen);
      if (first > uniform) conflict();
      assertCanonicalChunk(totalSize, first, uniform, 1, lastRealLen);
    } else if (nonZero)
      uniform = uniformFromFirstAnd(totalSize, first, lastIndex, lastRealLen);
  } else if (first && uniform) {
    assertCanonicalChunk(totalSize, first, uniform, chunkIndex, realLen);
  } else if (uniform) {
    // No chunk 0. All held chunks are full but possibly the highest.
    if (chunkIndex < lastIndex) {
      if (realLen !== uniform) conflict();
    } else {
      if (lastRealLen !== uniform) outside();
      if (realLen > uniform) conflict();
      if (!tailFits(totalSize, uniform, chunkIndex, realLen)) outside();
    }
  } else if (nonZero) {
    // The second non-zero chunk: the lower index is not the last one.
    const low = Math.min(chunkIndex, lastIndex);
    const high = Math.max(chunkIndex, lastIndex);
    const lowLen = low === chunkIndex ? realLen : lastRealLen;
    const highLen = high === chunkIndex ? realLen : lastRealLen;
    uniform = lowLen;
    if (first) {
      if (first > uniform) conflict();
      assertCanonicalChunk(totalSize, first, uniform, low, lowLen);
      assertCanonicalChunk(totalSize, first, uniform, high, highLen);
    } else {
      if (highLen > uniform) conflict();
      if (!tailFits(totalSize, uniform, high, highLen)) outside();
    }
  } else if (first) {
    if (chunkIndex === 1) {
      uniform = uniformFromFirstTwo(totalSize, first, realLen);
      if (first > uniform) conflict();
      assertCanonicalChunk(totalSize, first, uniform, 1, realLen);
    } else uniform = uniformFromFirstAnd(totalSize, first, chunkIndex, realLen);
  } else if (!loneFits(totalSize, chunkIndex, realLen)) outside();

  if (chunkIndex > lastIndex) {
    lastIndex = chunkIndex;
    lastRealLen = realLen;
  }
  const next: ReceiveManifest = {
    version: 2,
    count: manifest.count + 1,
    savedSize,
    firstSize: first,
    uniformSize: uniform,
    lastIndex,
    lastRealLen,
  };
  receiveProgress(next, totalSize);
  return next;
};

/**
 * Distinct-byte progress for a manifest. Every held chunk conforms to some
 * layout, so holding every chunk of the layout and holding totalSize bytes are
 * the same fact; a manifest where they disagree is refused.
 */
export const receiveProgress = (
  manifest: ReceiveManifest,
  totalSize: number,
): ReceiveProgress => {
  const { firstSize: first, uniformSize: uniform, count } = manifest;
  const complete =
    first > 0 &&
    (first === totalSize
      ? count === 1
      : uniform > 0 && count === 1 + Math.ceil((totalSize - first) / uniform));
  if ((manifest.savedSize === totalSize) !== complete)
    reject(
      first
        ? "receive completion has a chunk-index gap"
        : "receive completion is missing chunk zero",
    );
  return { savedSize: manifest.savedSize, complete };
};

/**
 * Where chunk `index` starts in the received file, or -1 while the layout
 * does not fix it yet (chunk 0 not held, or the uniform size unknown).
 */
export const receiveChunkOffset = (
  manifest: ReceiveManifest,
  index: number,
): number => {
  if (index === 0) return 0;
  const { firstSize: first, uniformSize: uniform } = manifest;
  if (!first || (index > 1 && !uniform)) return -1;
  return first + (index - 1) * uniform;
};

/** Real length of chunk `index` of a complete transfer. */
export const receiveChunkLength = (
  manifest: ReceiveManifest,
  totalSize: number,
  index: number,
): number =>
  layoutLength(totalSize, manifest.firstSize, manifest.uniformSize, index);

const isCount = (value: unknown): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 0;

/**
 * True when `value` is a well-formed manifest that matches the row it was read
 * from. Anything else (absent, from an older version, malformed, or out of
 * step with savedSize) is rebuilt from the chunk records rather than trusted.
 */
export const isCurrentReceiveManifest = (
  value: unknown,
  savedSize: number,
  totalSize: number,
): value is ReceiveManifest => {
  if (typeof value !== "object" || value === null) return false;
  const manifest = value as Partial<ReceiveManifest>;
  const { count, firstSize: first, uniformSize: uniform } = manifest;
  const { lastIndex, lastRealLen } = manifest;
  if (
    manifest.version !== 2 ||
    !isCount(count) ||
    !isCount(manifest.savedSize) ||
    !isCount(first) ||
    !isCount(uniform) ||
    !isCount(lastIndex) ||
    !isCount(lastRealLen) ||
    manifest.savedSize !== savedSize ||
    savedSize > totalSize ||
    first > totalSize ||
    first > CHUNK_LEN ||
    uniform > CHUNK_LEN ||
    lastRealLen > CHUNK_LEN ||
    lastIndex >= totalSize
  )
    return false;
  const nonZero = count - (first ? 1 : 0);
  if (
    nonZero < 0 ||
    (lastIndex === 0) !== (nonZero === 0) ||
    (lastIndex === 0) !== (lastRealLen === 0) ||
    nonZero > lastIndex
  )
    return false;
  if (first && uniform)
    return (
      first <= uniform &&
      first < totalSize &&
      // One non-zero chunk beside chunk 0 fixes the uniform size only as
      // chunk 1, or as a chunk only one layout holds.
      (nonZero >= 2 ||
        uniform ===
          (lastIndex === 1
            ? uniformFromFirstTwo(totalSize, first, lastRealLen)
            : uniformCandidates(totalSize, first, lastIndex, lastRealLen)
                .length === 1 &&
              uniformCandidates(
                totalSize,
                first,
                lastIndex,
                lastRealLen,
              )[0])) &&
      layoutLength(totalSize, first, uniform, lastIndex) === lastRealLen &&
      count <= 1 + Math.ceil((totalSize - first) / uniform) &&
      savedSize === first + (nonZero - 1) * uniform + lastRealLen
    );
  if (uniform)
    return (
      nonZero >= 2 &&
      lastRealLen <= uniform &&
      tailFits(totalSize, uniform, lastIndex, lastRealLen) &&
      savedSize === (nonZero - 1) * uniform + lastRealLen
    );
  if (nonZero > 1) return false;
  if (first)
    return nonZero
      ? lastIndex >= 2 &&
          first < totalSize &&
          uniformCandidates(totalSize, first, lastIndex, lastRealLen).length ===
            2 &&
          savedSize === first + lastRealLen
      : savedSize === first;
  return (
    savedSize === lastRealLen &&
    (nonZero === 0 || loneFits(totalSize, lastIndex, lastRealLen))
  );
};
