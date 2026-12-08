import {
  getMerkleRoot,
  newKeyPair,
  sign,
  verify,
  wasmLoader,
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
} from "@p2party/crypto";
import type { LibCrypto } from "@p2party/crypto";
import {
  CELL_BYTES,
  CELLS_PER_STRIPE,
  CLEAR_BYTES,
  PROFILES,
  STRIPE_BYTES,
  commit,
  decode,
  digest,
  encode,
  indexFields,
  parseIndex,
  random,
  receiptFields,
  utf8,
} from "./wire";
import type { Label, PieceIndex, Pickup, Receipt } from "./wire";

let ready: Promise<LibCrypto> | undefined;
export const cryptoModule = () =>
  (ready ??= wasmLoader(new WebAssembly.Memory({ initial: 32, maximum: 32 })));
const context = utf8.encode("p2party/swarm/xchacha/1");
const cellClear = CELL_BYTES - 16;
function nonce(id: Uint8Array, cell: number) {
  const bytes = new Uint8Array(24);
  bytes.set(id);
  new DataView(bytes.buffer).setBigUint64(16, BigInt(cell));
  return bytes;
}
export const fileSigner = async () => newKeyPair(await cryptoModule());
export async function signFields(fields: unknown, key: Uint8Array) {
  return encode(
    await sign(utf8.encode(JSON.stringify(fields)), key, await cryptoModule()),
  );
}
export async function verifyFields(
  fields: unknown,
  signature: string,
  key: string,
) {
  return verify(
    utf8.encode(JSON.stringify(fields)),
    decode(signature, 64),
    decode(key, 32),
    await cryptoModule(),
  );
}
export async function verifyIndex(index: PieceIndex, pin: string) {
  const parsed = parseIndex(index);
  const fields = indexFields(index);
  if (
    (await commit(fields)) !== pin ||
    !(await verifyFields(fields, index.signature, index.signer)) ||
    encode(await getMerkleRoot(parsed.leaves)) !== index.root
  )
    throw Error("File index verification failed");
  return parsed;
}
export async function verifyCustody(inv: Pickup, index: PieceIndex) {
  for (const [slot, r] of inv.receipts.entries()) {
    if (
      r.id !== inv.id ||
      r.pin !== inv.pin ||
      r.slot !== slot ||
      r.operator !== inv.hosts[slot].key ||
      r.bytes !== (index.count * STRIPE_BYTES) / 2 ||
      !Number.isSafeInteger(r.start) ||
      r.expires !== r.start + index.hours * 3600000 ||
      r.expires !== inv.receipts[0].expires ||
      !(await verifyFields(receiptFields(r), r.signature, r.operator))
    )
      throw Error("Invalid operator custody receipt");
    if (Date.now() >= r.expires) throw Error("Transfer expired");
  }
}
export async function verifyReceipt(
  r: Receipt,
  expected: Omit<Receipt, "signature">,
) {
  if (
    JSON.stringify(receiptFields(r)) !==
      JSON.stringify(receiptFields(expected)) ||
    !(await verifyFields(receiptFields(r), r.signature, expected.operator))
  )
    throw Error("Operator did not confirm the requested custody");
}
export function xor(a: Uint8Array<ArrayBuffer>, b: Uint8Array<ArrayBuffer>) {
  const out = a.slice();
  const words = new Uint32Array(out.buffer);
  const other = new Uint32Array(b.buffer, b.byteOffset, b.byteLength / 4);
  for (let i = 0; i < words.length; i++) words[i] ^= other[i];
  return out;
}
export function sealStripe(
  module: LibCrypto,
  key: Uint8Array,
  id: Uint8Array,
  stripe: number,
  clear: Uint8Array,
) {
  const record = new Uint8Array(STRIPE_BYTES);
  for (let i = 0; i < CELLS_PER_STRIPE; i++) {
    let part = clear.subarray(i * cellClear, (i + 1) * cellClear);
    if (part.length !== cellClear) {
      const padded = new Uint8Array(cellClear);
      padded.set(part);
      part = padded;
    }
    record.set(
      xchacha20Poly1305Seal(
        module,
        key,
        nonce(id, stripe * CELLS_PER_STRIPE + i),
        part,
        context,
      ),
      i * CELL_BYTES,
    );
  }
  const a = record.subarray(0, STRIPE_BYTES / 2),
    b = record.subarray(STRIPE_BYTES / 2);
  return [a, b, xor(a, b)] as const;
}
export function openStripe(
  module: LibCrypto,
  key: Uint8Array,
  id: Uint8Array,
  stripe: number,
  parts: Map<Label, Uint8Array<ArrayBuffer>>,
  length: number,
) {
  const a = parts.get(0) ?? xor(parts.get(1)!, parts.get(2)!);
  const b = parts.get(1) ?? xor(a, parts.get(2)!);
  const out = new Uint8Array(length);
  for (let i = 0; i < CELLS_PER_STRIPE; i++) {
    const half = i < CELLS_PER_STRIPE / 2 ? a : b;
    const off = (i % (CELLS_PER_STRIPE / 2)) * CELL_BYTES;
    const clear = xchacha20Poly1305Open(
      module,
      key,
      nonce(id, stripe * CELLS_PER_STRIPE + i),
      half.subarray(off, off + CELL_BYTES),
      context,
    );
    if (!clear) throw Error("File authentication failed");
    if (i * cellClear < length)
      out.set(clear.subarray(0, length - i * cellClear), i * cellClear);
  }
  return out;
}
export interface Metadata {
  name: string;
  size: number;
  salt: string;
  root: string;
}
export async function clearLeaf(
  salt: Uint8Array,
  stripe: number,
  data: Uint8Array<ArrayBuffer>,
) {
  const leaf = new Uint8Array(salt.length + 4 + 64);
  leaf.set(salt);
  new DataView(leaf.buffer).setUint32(salt.length, stripe);
  leaf.set(await digest(data), salt.length + 4);
  return digest(leaf);
}
export const root = async (leaves: Uint8Array) =>
  encode(await getMerkleRoot(leaves));
export function sealMetadata(
  module: LibCrypto,
  key: Uint8Array,
  id: Uint8Array,
  meta: Metadata,
) {
  const data = utf8.encode(JSON.stringify(meta));
  if (data.length > 4094) throw Error("Filename exceeds metadata budget");
  const padded = random(4096);
  new DataView(padded.buffer).setUint16(0, data.length);
  padded.set(data, 2);
  return encode(
    xchacha20Poly1305Seal(
      module,
      key,
      nonce(id, Number.MAX_SAFE_INTEGER),
      padded,
      context,
    ),
  );
}
export function openMetadata(
  module: LibCrypto,
  key: Uint8Array,
  id: Uint8Array,
  index: PieceIndex,
) {
  const data = xchacha20Poly1305Open(
    module,
    key,
    nonce(id, Number.MAX_SAFE_INTEGER),
    decode(index.sealed, 4112),
    context,
  );
  if (!data) throw Error("Incorrect pickup key");
  const length = new DataView(data.buffer, data.byteOffset).getUint16(0);
  const meta: Metadata = JSON.parse(
    new TextDecoder().decode(data.subarray(2, 2 + length)),
  );
  if (
    typeof meta.name !== "string" ||
    !Number.isSafeInteger(meta.size) ||
    meta.size < 0 ||
    meta.size > PROFILES[index.hours] ||
    Math.max(1, Math.ceil(meta.size / CLEAR_BYTES)) !== index.count
  )
    throw Error("Invalid private metadata");
  decode(meta.salt, 32);
  decode(meta.root, 64);
  return meta;
}
