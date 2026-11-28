import { CHUNK_LEN, RECEIVE_WRITE_AHEAD_BYTES } from "../utils/constants";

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
 * A row without a current one (none, or an older version) has it rebuilt
 * once from the chunk records (`buildReceiveManifest`) and persisted with the
 * next insert.
 */
export interface ReceiveManifest {
  version: 2;
  /** Number of distinct chunk indices held. */
  count: number;
  /**
   * Chunk indices held from 0 without a gap: the contiguous prefix of the
   * file, every chunk of it proven against the Merkle root before it was
   * stored. Chunks are accepted only RECEIVE_WRITE_AHEAD_BYTES past its end.
   */
  contiguous: number;
  /**
   * Sum of their real lengths. It must equal the row's savedSize: a row
   * rewritten by code that does not maintain the manifest (0.14.10 drops the
   * field, but a stale copy must never be trusted) is rebuilt instead.
   */
  savedSize: number;
  /** Real bytes in every chunk but the last; 0 while not yet determined. */
  uniformSize: number;
  /** The one chunk held while uniformSize is undetermined. */
  pendingIndex?: number;
  pendingRealLen?: number;
}

export interface ReceiveProgress {
  savedSize: number;
  complete: boolean;
}

export const EMPTY_RECEIVE_MANIFEST: ReceiveManifest = {
  version: 2,
  count: 0,
  contiguous: 0,
  savedSize: 0,
  uniformSize: 0,
};

const reject = (message: string): never => {
  throw new ReceiveChunkRejectedError(message);
};

// The canonical layout for a uniform size: every chunk but the last carries
// uniformSize real bytes, the last carries the remainder.
const assertCanonicalChunk = (
  chunkIndex: number,
  realLen: number,
  uniformSize: number,
  totalSize: number,
): void => {
  const expectedCount = Math.ceil(totalSize / uniformSize);
  const finalIndex = expectedCount - 1;
  if (chunkIndex >= expectedCount)
    reject("receive chunk index exceeds canonical manifest");
  const expectedLength =
    chunkIndex === finalIndex
      ? totalSize - uniformSize * finalIndex
      : uniformSize;
  if (realLen !== expectedLength)
    reject("receive chunk length conflicts with manifest");
};

/**
 * Full validation of a set of held chunk records, and the manifest that
 * describes them. This is the layout check 0.14.10 ran on every chunk; it now
 * runs only to rebuild a missing or stale manifest.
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

  const zero = ordered.find((record) => record.chunkIndex === 0);
  let uniformSize = 0;
  if (zero) uniformSize = zero.realLen;
  else if (ordered.length >= 2)
    for (const record of ordered)
      uniformSize = Math.max(uniformSize, record.realLen);

  if (uniformSize > 0) {
    for (const record of ordered)
      assertCanonicalChunk(
        record.chunkIndex,
        record.realLen,
        uniformSize,
        totalSize,
      );
    let contiguous = 0;
    while (
      contiguous < ordered.length &&
      ordered[contiguous].chunkIndex === contiguous
    )
      contiguous++;
    const manifest: ReceiveManifest = {
      version: 2,
      count: ordered.length,
      contiguous,
      savedSize,
      uniformSize,
    };
    receiveProgress(manifest, totalSize);
    return manifest;
  }

  // One non-zero out-of-order chunk cannot establish the uniform size. It is
  // valid partial progress, but can never by itself claim completion.
  if (savedSize === totalSize)
    reject("receive completion is missing chunk zero");
  return ordered.length === 0
    ? { ...EMPTY_RECEIVE_MANIFEST }
    : {
        version: 2,
        count: 1,
        contiguous: 0,
        savedSize,
        uniformSize: 0,
        pendingIndex: ordered[0].chunkIndex,
        pendingRealLen: ordered[0].realLen,
      };
};

/**
 * The manifest after adding one chunk index not yet held. Throws
 * ReceiveChunkRejectedError exactly when `buildReceiveManifest` over the held
 * records plus this one would; constant time and no record reads.
 *
 * `contiguous` moves past this chunk when it is the prefix's next one, and
 * covers every chunk once the transfer is complete; chunks held further on
 * that the prefix now reaches are counted by `extendContiguousPrefix`, which
 * reads them.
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
  const next = advanceHeld(manifest, totalSize, chunkIndex, realLen);
  return {
    ...next,
    contiguous: receiveProgress(next, totalSize).complete
      ? next.count
      : chunkIndex === manifest.contiguous && next.uniformSize > 0
        ? manifest.contiguous + 1
        : manifest.contiguous,
  };
};

/**
 * Move the prefix past held chunks it now reaches. `isHeld` reads the chunk
 * records; at most the chunks accepted ahead of the prefix are read.
 */
export const extendContiguousPrefix = async (
  manifest: ReceiveManifest,
  totalSize: number,
  isHeld: (chunkIndex: number) => boolean | Promise<boolean>,
): Promise<ReceiveManifest> => {
  if (manifest.uniformSize === 0) return manifest;
  const expected = Math.ceil(totalSize / manifest.uniformSize);
  let contiguous = manifest.contiguous;
  while (contiguous < expected && (await isHeld(contiguous))) contiguous++;
  return contiguous === manifest.contiguous
    ? manifest
    : { ...manifest, contiguous };
};

/**
 * True when a chunk at `chunkIndex` ends at most RECEIVE_WRITE_AHEAD_BYTES past
 * the end of the contiguous prefix. Before chunk 0 fixes the uniform size,
 * every chunk is taken to be CHUNK_LEN long, the most it can be, so the bound
 * still holds in bytes.
 */
export const isWithinWriteAhead = (
  manifest: ReceiveManifest,
  totalSize: number,
  chunkIndex: number,
): boolean => {
  const unit = manifest.uniformSize > 0 ? manifest.uniformSize : CHUNK_LEN;
  const prefixEnd = Math.min(manifest.contiguous * unit, totalSize);
  const chunkEnd = Math.min((chunkIndex + 1) * unit, totalSize);
  return chunkEnd - prefixEnd <= RECEIVE_WRITE_AHEAD_BYTES;
};

const advanceHeld = (
  manifest: ReceiveManifest,
  totalSize: number,
  chunkIndex: number,
  realLen: number,
): ReceiveManifest => {
  const savedSize = manifest.savedSize + realLen;
  if (!Number.isSafeInteger(savedSize) || savedSize > totalSize)
    reject("receive chunks exceed declared total");

  if (manifest.uniformSize > 0) {
    // Every held chunk already conforms to this uniform size, so a chunk that
    // conforms too cannot change it, and one that does not is refused.
    assertCanonicalChunk(chunkIndex, realLen, manifest.uniformSize, totalSize);
    const next: ReceiveManifest = {
      version: 2,
      count: manifest.count + 1,
      contiguous: manifest.contiguous,
      savedSize,
      uniformSize: manifest.uniformSize,
    };
    receiveProgress(next, totalSize);
    return next;
  }

  if (manifest.count === 0) {
    if (chunkIndex === 0) {
      // Chunk zero fixes the uniform size (and conforms to it by definition).
      const next: ReceiveManifest = {
        version: 2,
        count: 1,
        contiguous: 0,
        savedSize,
        uniformSize: realLen,
      };
      receiveProgress(next, totalSize);
      return next;
    }
    if (savedSize === totalSize)
      reject("receive completion is missing chunk zero");
    return {
      version: 2,
      count: 1,
      contiguous: 0,
      savedSize,
      uniformSize: 0,
      pendingIndex: chunkIndex,
      pendingRealLen: realLen,
    };
  }

  // Exactly one non-zero chunk is pending. Two chunks fix the uniform size:
  // chunk zero's length if this is it, otherwise the larger of the two (only
  // the last chunk is short). Both must then conform.
  const pendingIndex = manifest.pendingIndex!;
  const pendingRealLen = manifest.pendingRealLen!;
  const uniformSize =
    chunkIndex === 0 ? realLen : Math.max(pendingRealLen, realLen);
  assertCanonicalChunk(pendingIndex, pendingRealLen, uniformSize, totalSize);
  assertCanonicalChunk(chunkIndex, realLen, uniformSize, totalSize);
  const next: ReceiveManifest = {
    version: 2,
    count: 2,
    contiguous: 0,
    savedSize,
    uniformSize,
  };
  receiveProgress(next, totalSize);
  return next;
};

/**
 * Distinct-byte progress for a manifest. Every held chunk conforms to the
 * canonical layout, so holding all expected indices and holding totalSize
 * bytes are the same fact; a manifest where they disagree is refused.
 */
export const receiveProgress = (
  manifest: ReceiveManifest,
  totalSize: number,
): ReceiveProgress => {
  const complete =
    manifest.uniformSize > 0 &&
    manifest.count === Math.ceil(totalSize / manifest.uniformSize);
  if ((manifest.savedSize === totalSize) !== complete)
    reject("receive completion has a chunk-index gap");
  return { savedSize: manifest.savedSize, complete };
};

const isCount = (value: unknown): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 0;

/**
 * True when `value` is a well-formed manifest that matches the row it was read
 * from. Anything else (absent on a 0.14.10 row, malformed, or out of step with
 * savedSize) is rebuilt from the chunk records rather than trusted.
 */
export const isCurrentReceiveManifest = (
  value: unknown,
  savedSize: number,
  totalSize: number,
): value is ReceiveManifest => {
  if (typeof value !== "object" || value === null) return false;
  const manifest = value as Partial<ReceiveManifest>;
  if (
    manifest.version !== 2 ||
    !isCount(manifest.count) ||
    !isCount(manifest.contiguous) ||
    manifest.contiguous > manifest.count ||
    !isCount(manifest.savedSize) ||
    !isCount(manifest.uniformSize) ||
    manifest.savedSize !== savedSize ||
    manifest.savedSize > totalSize ||
    manifest.uniformSize > CHUNK_LEN ||
    manifest.uniformSize > totalSize
  )
    return false;
  if (manifest.uniformSize > 0) {
    // `count` canonical chunks hold count × uniformSize bytes, or one less
    // full chunk plus the final remainder when the final chunk is among them.
    const expectedCount = Math.ceil(totalSize / manifest.uniformSize);
    const finalLength = totalSize - manifest.uniformSize * (expectedCount - 1);
    return (
      manifest.pendingIndex === undefined &&
      manifest.pendingRealLen === undefined &&
      manifest.count >= 1 &&
      manifest.count <= expectedCount &&
      (manifest.count < expectedCount ||
        manifest.contiguous === manifest.count) &&
      (manifest.savedSize === manifest.count * manifest.uniformSize ||
        manifest.savedSize ===
          (manifest.count - 1) * manifest.uniformSize + finalLength)
    );
  }
  if (manifest.contiguous !== 0) return false;
  if (manifest.count === 0)
    return (
      manifest.savedSize === 0 &&
      manifest.pendingIndex === undefined &&
      manifest.pendingRealLen === undefined
    );
  return (
    manifest.count === 1 &&
    isCount(manifest.pendingIndex) &&
    manifest.pendingIndex > 0 &&
    manifest.pendingIndex < totalSize &&
    isCount(manifest.pendingRealLen) &&
    manifest.pendingRealLen > 0 &&
    manifest.pendingRealLen === manifest.savedSize
  );
};
