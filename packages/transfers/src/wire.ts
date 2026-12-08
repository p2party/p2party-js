import { BASE64URL, fromBase64Url } from "@p2party/protocol";
import { sha512 } from "@p2party/crypto";
/** Version 1 of the link-transfer service. A piece has the same size even at EOF. */
export const SWARM_PATH = "/service/swarm/v1";
export const CELL_BYTES = 262144;
export const CELLS_PER_STRIPE = 16;
export const STRIPE_BYTES = CELL_BYTES * CELLS_PER_STRIPE;
export const PIECE_BYTES = STRIPE_BYTES / 2;
export const CLEAR_BYTES = (CELL_BYTES - 16) * CELLS_PER_STRIPE;
export const PROFILES = { 24: 5e9, 72: 10e9, 120: 20e9 } as const;
export type Term = keyof typeof PROFILES;
export type Label = 0 | 1 | 2;
export type Slot = 0 | 1;
export const utf8 = new TextEncoder();
export const encode = (value: Uint8Array) => value.toBase64(BASE64URL);
export function decode(value: string, length?: number) {
  const bytes = fromBase64Url(value);
  if (length !== undefined && bytes.length !== length)
    throw Error("Invalid field length");
  return bytes;
}
export { randomBytes as random, sha512 as digest } from "@p2party/crypto";
export const countFor = (bytes: number) =>
  Math.max(1, Math.ceil(bytes / CLEAR_BYTES));

export interface HelperPlan {
  stride: number;
  offset: number;
  pieces: number;
}

export function checkHelperPlan(plan: HelperPlan, count: number) {
  if (
    !plan ||
    !Number.isSafeInteger(plan.stride) ||
    plan.stride < 1 ||
    plan.stride > count ||
    !Number.isSafeInteger(plan.offset) ||
    plan.offset < 0 ||
    plan.offset >= plan.stride ||
    !Number.isSafeInteger(plan.pieces) ||
    plan.pieces < 0 ||
    plan.pieces > Math.ceil((count - plan.offset) / plan.stride)
  )
    throw Error("Invalid volunteer cache plan");
}

/** Only this allowance leaves the sender. Anyone with the pickup link can still read. */
export function helperPlan(
  count: number,
  stride: number,
  expectedRecipients: number,
): HelperPlan {
  if (!Number.isSafeInteger(expectedRecipients) || expectedRecipients < 1)
    throw Error("Enter a positive whole number of expected recipients");
  const eligible = Math.ceil(count / stride);
  const plan = {
    stride,
    offset: 0,
    pieces: eligible - Math.floor(eligible / expectedRecipients),
  };
  checkHelperPlan(plan, count);
  return plan;
}

/** Each eligible stripe has a single volunteer custodian in addition to its durable store. */
export function helperSlotLimit(plan: HelperPlan, slot: Slot): number {
  const first = plan.offset % 2 === slot;
  if (plan.stride % 2 === 0) return first ? plan.pieces : 0;
  return Math.floor(plan.pieces / 2) + (first ? plan.pieces % 2 : 0);
}
export function checkShape(
  count: number,
  hours: number,
): asserts hours is Term {
  if (
    !Object.hasOwn(PROFILES, hours) ||
    !Number.isSafeInteger(count) ||
    count < 1 ||
    count > countFor(PROFILES[hours as Term])
  )
    throw Error("Invalid transfer profile");
}
export const placement = (bits: Uint8Array, stripe: number, slot: Slot): Slot =>
  (((bits[stripe >> 3] >> (stripe & 7)) & 1) ^ slot) as Slot;
export const commit = async (value: unknown) =>
  encode(await sha512(utf8.encode(JSON.stringify(value))));

export interface PieceIndex {
  version: 1;
  id: string;
  count: number;
  hours: Term;
  layout: string;
  leaves: string;
  root: string;
  sealed: string;
  signer: string;
  signature: string;
  helperPlan?: HelperPlan;
}
export const indexFields = (index: PieceIndex) => [
  "p2party/swarm/index/1",
  index.id,
  index.hours,
  index.count,
  index.layout,
  index.root,
  index.sealed,
  index.signer,
  ...(index.helperPlan
    ? [
        index.helperPlan.stride,
        index.helperPlan.offset,
        index.helperPlan.pieces,
      ]
    : []),
];
export function parseIndex(index: PieceIndex) {
  if (index?.version !== 1) throw Error("Unsupported transfer index");
  checkShape(index.count, index.hours);
  if (index.helperPlan !== undefined)
    checkHelperPlan(index.helperPlan, index.count);
  decode(index.id, 16);
  decode(index.root, 64);
  decode(index.signer, 32);
  decode(index.signature, 64);
  if (index.sealed.length > 16384) throw Error("Metadata exceeds limit");
  const layout = decode(index.layout, Math.ceil(index.count / 8));
  const leaves = decode(index.leaves, index.count * 3 * 64);
  return { layout, leaves };
}
export function pieceDigest(leaves: Uint8Array, stripe: number, label: Label) {
  const start = (stripe * 3 + label) * 64;
  return encode(leaves.subarray(start, start + 64));
}
export interface Receipt {
  id: string;
  pin: string;
  slot: Slot;
  bytes: number;
  start: number;
  expires: number;
  operator: string;
  signature: string;
}
export const receiptFields = (r: Omit<Receipt, "signature">) => [
  "p2party/swarm/custody/1",
  r.id,
  r.pin,
  r.slot,
  r.bytes,
  r.start,
  r.expires,
  r.operator,
];
export interface MemberLimits {
  uploadBytesPerSecond: number;
  downloadBytesPerSecond: number;
  storageBytes: number;
  slots: number;
}
export function checkOrigin(raw: string): string {
  const url = new URL(raw);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    url.origin !== raw ||
    !(url.protocol === "https:" || (local && url.protocol === "http:"))
  )
    throw Error(
      "A canonical HTTPS origin is required (HTTP is allowed on loopback)",
    );
  return raw;
}
export interface Endpoint {
  origin: string;
  key: string;
}
export interface ReadHost extends Endpoint {
  token: string;
}
export interface Pickup {
  type: "pickup";
  rendezvous: string;
  version: 1;
  id: string;
  pin: string;
  key: string;
  hosts: [ReadHost, ReadHost];
  receipts: [Receipt, Receipt];
}
export interface Helper {
  type: "helper";
  rendezvous: string;
  version: 1;
  id: string;
  pin: string;
  hosts: [ReadHost, ReadHost];
  stride: number;
  offset: number;
  expires: number;
}
export type Invitation = Pickup | Helper;
export function fragment(invite: Invitation) {
  return "#swarm1=" + encode(utf8.encode(JSON.stringify(invite)));
}
export function readFragment(hash: string): Invitation {
  if (!hash.startsWith("#swarm1=") || hash.length > 32768)
    throw Error("Invalid transfer link");
  const inv: Invitation = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(decode(hash.slice(8))),
  );
  if (
    inv.version !== 1 ||
    !["helper", "pickup"].includes(inv.type) ||
    !Array.isArray(inv.hosts) ||
    inv.hosts.length !== 2 ||
    inv.hosts[0].origin === inv.hosts[1].origin ||
    inv.hosts[0].key === inv.hosts[1].key
  )
    throw Error("Invalid swarm invitation");
  decode(inv.id, 16);
  decode(inv.pin, 64);
  decode(inv.rendezvous, 32);
  for (const host of inv.hosts) {
    checkOrigin(host.origin);
    decode(host.key, 32);
    decode(host.token, 32);
  }
  if (inv.type === "pickup") {
    decode(inv.key, 32);
    if (!Array.isArray(inv.receipts) || inv.receipts.length !== 2)
      throw Error("Missing custody receipts");
  } else if (
    !Number.isSafeInteger(inv.stride) ||
    inv.stride < 1 ||
    !Number.isSafeInteger(inv.offset) ||
    inv.offset < 0 ||
    inv.offset >= inv.stride ||
    !Number.isSafeInteger(inv.expires)
  )
    throw Error("Invalid helper assignment");
  return inv;
}
/** Reserve the same work once, even when multiple parallel sources offer it. */
export function rarestFirst<T>(
  work: readonly T[],
  availability: (item: T) => number,
) {
  return work
    .map((item) => ({ item, count: availability(item) }))
    .filter(({ count }) => count > 0)
    .sort((a, b) => a.count - b.count)
    .map(({ item }) => item);
}
