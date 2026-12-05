/**
 * The room's content layer (spec section 7, as the owner amended it on 5
 * December): one reader per ciphertext.
 *
 * - A text is sealed separately for each recipient, under that recipient's
 *   own content key from its own envelope capsule. A file is sealed for each
 *   recipient under a per-recipient, per-file content key: the manifest at
 *   index 0 and chunk i at index i + 1, so each nonce comes from the index.
 *   No byte a sender encrypts can be opened by two recipients, and no member
 *   that forwards a record can open any of it.
 * - The author signs a file's manifest: its id, size, chunk size and the
 *   SHA-512 Merkle root over the plaintext chunks, each leaf salted with a
 *   random per-file value, so the root says nothing to a non-recipient. The
 *   manifest travels inside each recipient's envelope. A recipient checks
 *   every chunk after decryption against that signed root, whoever
 *   delivered it.
 * - A recipient's receipts: a token from its own content key for each text
 *   and each run of chunks (a forwarder cannot forge one), and for a whole
 *   file a receipt signed with its certified identity over the root.
 *
 * The future swarm keeps this shape: a member that holds chunk i of a file
 * decrypts and verifies it, seals it again under its own content key for one
 * other recipient (a capsule it seals itself), with the author's signed
 * manifest inside, and the recipient checks the chunk against the author's
 * root as it does any other. Stores are addressed by (file id, chunk index).
 */
import {
  isSignature,
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import { isRollingDigest } from "./rollingGroupProtocol";
import type { DynamicFrame } from "./dynamicGroupWire";
import { hex, unhex } from "./volunteerChannels";

/** Plaintext bytes per file chunk: one chunk, its proof and the record's
 * header fill one 65,490-byte cell. */
export const ROOM_CHUNK_BYTES = 59_392;
/** The largest file a room carries: 64 GiB. A manifest that names more is
 * refused before anything is allocated for it. */
export const ROOM_FILE_MAX_BYTES = 64 * 2 ** 30;
export const ROOM_FILE_MAX_CHUNKS = Math.ceil(
  ROOM_FILE_MAX_BYTES / ROOM_CHUNK_BYTES,
);
/** The longest Merkle path a chunk carries: 2^40 chunks. */
const MAX_DEPTH = 40;
const HASH = 64;

const sha512 = async (...parts: Uint8Array[]) => {
  const size = parts.reduce((n, p) => n + p.length, 0);
  const input = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    input.set(part, at);
    at += part.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-512", input));
};
const u64 = (n: number) => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
};

/** A salted leaf: SHA-512(0x00 ‖ salt ‖ u64(index) ‖ chunk). */
export const chunkLeaf = (salt: Uint8Array, index: number, chunk: Uint8Array) =>
  sha512(Uint8Array.of(0), salt, u64(index), chunk);
const node = (left: Uint8Array, right: Uint8Array) =>
  sha512(Uint8Array.of(1), left, right);

/** Every level of the tree, leaves first; an odd last node moves up as is. */
export async function merkleLevels(leaves: Uint8Array[]) {
  if (!leaves.length) throw Error("A file has at least one chunk.");
  const levels = [leaves];
  while (levels[levels.length - 1].length > 1) {
    const below = levels[levels.length - 1];
    const above: Uint8Array[] = [];
    for (let i = 0; i < below.length; i += 2)
      above.push(
        i + 1 < below.length ? await node(below[i], below[i + 1]) : below[i],
      );
    levels.push(above);
  }
  return levels;
}
/** The siblings of leaf `index`, bottom up, skipping levels where it has none. */
export function merkleProof(levels: Uint8Array[][], index: number) {
  const proof: Uint8Array[] = [];
  let at = index;
  for (const level of levels.slice(0, -1)) {
    const sibling = at ^ 1;
    if (sibling < level.length) proof.push(level[sibling]);
    at >>= 1;
  }
  return proof;
}
/** Check a leaf against a root for a tree of `count` leaves. */
export async function verifyMerkle(
  root: Uint8Array,
  count: number,
  index: number,
  leaf: Uint8Array,
  proof: readonly Uint8Array[],
) {
  if (index < 0 || index >= count || proof.length > MAX_DEPTH) return false;
  let hash = leaf,
    at = index,
    width = count,
    used = 0;
  while (width > 1) {
    const sibling = at ^ 1;
    if (sibling < width) {
      const other = proof[used++];
      if (!other || other.length !== HASH) return false;
      hash = at & 1 ? await node(other, hash) : await node(hash, other);
    }
    at >>= 1;
    width = Math.ceil(width / 2);
  }
  return (
    used === proof.length &&
    hash.length === root.length &&
    hash.every((b, i) => b === root[i])
  );
}

/** What a chunk's sealed body holds: its Merkle path, then its bytes. */
export function packChunk(proof: readonly Uint8Array[], chunk: Uint8Array) {
  const out = new Uint8Array(1 + proof.length * HASH + chunk.length);
  out[0] = proof.length;
  proof.forEach((p, i) => out.set(p, 1 + i * HASH));
  out.set(chunk, 1 + proof.length * HASH);
  return out;
}
export function readChunk(plain: Uint8Array) {
  const depth = plain[0];
  if (plain.length < 1 || depth > MAX_DEPTH || plain.length < 1 + depth * HASH)
    throw Error("Invalid file chunk.");
  const proof = Array.from({ length: depth }, (_, i) =>
    plain.subarray(1 + i * HASH, 1 + (i + 1) * HASH),
  );
  return { proof, chunk: plain.subarray(1 + depth * HASH) };
}

/** A file as its author signs it. */
export type FileManifest = {
  v: 1;
  /** 32 random bytes, lowercase hex: the file's address in every store. */
  file: string;
  name: string;
  type: string;
  size: number;
  chunk: number;
  chunks: number;
  /** The leaves' salt, 32 bytes hex; only recipients see it. */
  salt: string;
  /** The Merkle root over the salted plaintext leaves, 128 hex. */
  root: string;
  author: string;
  anchor: string;
  head: string;
  epoch: number;
  signature: string;
};
const manifestFields = (m: Omit<FileManifest, "signature">) => [
  m.v,
  m.anchor,
  m.head,
  m.epoch,
  m.author,
  m.file,
  m.name,
  m.type,
  m.size,
  m.chunk,
  m.chunks,
  m.salt,
  m.root,
];

/** Read a file's chunks once: their leaves, root and the signed manifest. */
export async function prepareFile(
  file: Blob & { name?: string; type?: string },
  context: { anchor: string; head: string; epoch: number; author: string },
  signer: RollingSigner,
  signal?: AbortSignal,
): Promise<{ manifest: FileManifest; levels: Uint8Array[][] }> {
  if (file.size > ROOM_FILE_MAX_BYTES)
    throw Error("A room carries files of up to 64 GiB.");
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const chunks = Math.max(1, Math.ceil(file.size / ROOM_CHUNK_BYTES));
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < chunks; i++) {
    signal?.throwIfAborted();
    const bytes = new Uint8Array(
      await file
        .slice(i * ROOM_CHUNK_BYTES, (i + 1) * ROOM_CHUNK_BYTES)
        .arrayBuffer(),
    );
    leaves.push(await chunkLeaf(salt, i, bytes));
  }
  const levels = await merkleLevels(leaves);
  const fields: Omit<FileManifest, "signature"> = {
    v: 1,
    file: hex(crypto.getRandomValues(new Uint8Array(32))),
    name: (file.name ?? "file").slice(0, 255),
    type: (file.type ?? "").slice(0, 255),
    size: file.size,
    chunk: ROOM_CHUNK_BYTES,
    chunks,
    salt: hex(salt),
    root: hex(levels[levels.length - 1][0]),
    ...context,
  };
  return {
    manifest: {
      ...fields,
      signature: await signer.sign(
        rollingBytes("file-manifest", manifestFields(fields)),
      ),
    },
    levels,
  };
}
/** Rebuild the levels of a prepared file, as after a reload. */
export async function fileLevels(file: Blob, manifest: FileManifest) {
  const salt = unhex(manifest.salt),
    leaves: Uint8Array[] = [];
  for (let i = 0; i < manifest.chunks; i++)
    leaves.push(
      await chunkLeaf(
        salt,
        i,
        new Uint8Array(
          await file
            .slice(i * manifest.chunk, (i + 1) * manifest.chunk)
            .arrayBuffer(),
        ),
      ),
    );
  const levels = await merkleLevels(leaves);
  if (hex(levels[levels.length - 1][0]) !== manifest.root)
    throw Error("The saved file changed since it was sent.");
  return levels;
}
/** Check a manifest's shape and its author's signature. */
export async function verifyFileManifest(
  value: unknown,
  anchor: string,
): Promise<FileManifest> {
  const m = value as FileManifest;
  if (
    !m ||
    typeof m !== "object" ||
    m.v !== 1 ||
    m.anchor !== anchor ||
    !/^[0-9a-f]{64}$/u.test(m.file) ||
    typeof m.name !== "string" ||
    m.name.length > 255 ||
    typeof m.type !== "string" ||
    m.type.length > 255 ||
    !Number.isSafeInteger(m.size) ||
    m.size < 0 ||
    m.size > ROOM_FILE_MAX_BYTES ||
    m.chunk !== ROOM_CHUNK_BYTES ||
    m.chunks !== Math.max(1, Math.ceil(m.size / m.chunk)) ||
    !/^[0-9a-f]{64}$/u.test(m.salt) ||
    !isRollingDigest(m.root) ||
    !isRollingDigest(m.head) ||
    !Number.isSafeInteger(m.epoch) ||
    typeof m.author !== "string" ||
    !isSignature(m.signature)
  )
    throw Error("Invalid file manifest.");
  const { signature, ...fields } = m;
  await verifyRollingSignature(
    m.author,
    rollingBytes("file-manifest", manifestFields(fields)),
    signature,
  );
  return m;
}
/** Check one decrypted chunk against the author's signed root. */
export async function verifyChunk(
  manifest: FileManifest,
  index: number,
  plain: Uint8Array,
) {
  const { proof, chunk } = readChunk(plain);
  const expected =
    index === manifest.chunks - 1
      ? manifest.size - index * manifest.chunk
      : manifest.chunk;
  if (
    !Number.isSafeInteger(index) ||
    index < 0 ||
    index >= manifest.chunks ||
    chunk.length !== Math.max(0, expected) ||
    !(await verifyMerkle(
      unhex(manifest.root),
      manifest.chunks,
      index,
      await chunkLeaf(unhex(manifest.salt), index, chunk),
      proof,
    ))
  )
    throw Error("A file chunk does not match its author's signed root.");
  return chunk;
}

/** A recipient's signed receipt of a whole file. */
export const fileReceiptBytes = (
  anchor: string,
  manifest: Pick<FileManifest, "file" | "root" | "author">,
  recipient: string,
) =>
  rollingBytes("file-receipt", [
    anchor,
    manifest.file,
    manifest.root,
    manifest.author,
    recipient,
  ]);

// ---------------------------------------------------- sealed records

/** One recipient's share of a sealed record. */
export type SealedPart = {
  /** The recipient's member digest, 128 hex. */
  to: string;
  /** The envelope id, 128 hex. */
  envelope: string;
  /** The capsule that carries this recipient's content key; empty for a
   * later chunk of a file whose key the recipient already holds. */
  capsule: Uint8Array;
  body: Uint8Array;
};
const MAX_CAPSULE = 64 * 1024;
/** A record with one part per recipient: the header lists each part's
 * recipient, envelope and sizes; the bytes hold each capsule and body. */
export function packParts(
  header: { kind: string; bytes?: never; [key: string]: unknown },
  parts: readonly SealedPart[],
): DynamicFrame {
  const size = parts.reduce((n, p) => n + p.capsule.length + p.body.length, 0);
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const p of parts) {
    bytes.set(p.capsule, at);
    bytes.set(p.body, at + p.capsule.length);
    at += p.capsule.length + p.body.length;
  }
  return {
    ...header,
    parts: parts.map((p) => [
      p.to,
      p.envelope,
      p.capsule.length,
      p.body.length,
    ]),
    bytes,
  };
}
export function readParts(f: DynamicFrame, limit: number): SealedPart[] {
  const bytes = f.bytes,
    list = f.parts;
  if (
    !(bytes instanceof Uint8Array) ||
    !Array.isArray(list) ||
    !list.length ||
    list.length > limit
  )
    throw Error("Invalid sealed group record.");
  const parts: SealedPart[] = [];
  const seen = new Set<string>();
  let at = 0;
  for (const entry of list as unknown[]) {
    if (
      !Array.isArray(entry) ||
      entry.length !== 4 ||
      !isRollingDigest(entry[0]) ||
      seen.has(entry[0]) ||
      !isRollingDigest(entry[1]) ||
      !Number.isSafeInteger(entry[2]) ||
      entry[2] < 0 ||
      entry[2] > MAX_CAPSULE ||
      !Number.isSafeInteger(entry[3]) ||
      entry[3] < 1 ||
      at + entry[2] + entry[3] > bytes.length
    )
      throw Error("Invalid sealed group record.");
    seen.add(entry[0]);
    parts.push({
      to: entry[0],
      envelope: entry[1],
      capsule: bytes.subarray(at, at + entry[2]),
      body: bytes.subarray(at + entry[2], at + entry[2] + entry[3]),
    });
    at += entry[2] + entry[3];
  }
  if (at !== bytes.length) throw Error("Invalid sealed group record.");
  return parts;
}
