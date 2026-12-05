/**
 * p2party/room-testing: a test-only stand-in for the group envelopes, for
 * the SDK's tests and the tests of applications that run p2party/room. Never
 * use it where people send real messages.
 *
 * It keeps the interface and the semantics the site relies on: signed
 * per-addressee prekey batches checked through the caller's verify callback,
 * single-use prekeys per peer, one capsule per recipient bound to the sender,
 * the recipient and the message ID, a bounded open cache, and an unknown-key
 * error once a browser no longer holds a prekey (reload or new generation).
 * The KEM is plain X25519 from WebCrypto, without ML-KEM-1024 or HQC-5.
 * Capsules and advertisement entries are zero-padded to the real suite's
 * sizes so frame budgets see realistic records. Never ship this file.
 */
import {
  GROUP_ENVELOPE_ADVERT_ENTRY_BYTES,
  GROUP_ENVELOPE_CAPSULE_BYTES,
  GROUP_ENVELOPE_SUITE,
  type GroupContentKey,
  type GroupEnvelopeModule,
  type GroupEnvelopeScope,
  type GroupEnvelopes,
} from "./room/groupEnvelopeApi";

const encoder = new TextEncoder();
const DOMAIN = encoder.encode("p2party/group-envelope/v1");
const MAX_STOCK = 7;
const CACHE = 256;
const HEADER = 1 + 64 + 64 + 64 + 64 + 16 + 1;
const ENTRY = GROUP_ENVELOPE_ADVERT_ENTRY_BYTES;
const CAPSULE = GROUP_ENVELOPE_CAPSULE_BYTES;
const WRAPPED = 32 + 16;

export class FakeGroupEnvelopeUnknownKey extends Error {
  constructor() {
    super("The capsule names a prekey this browser no longer holds.");
    this.name = "GroupEnvelopeUnknownKey";
  }
}

const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};
const u64 = (n: bigint) => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n);
  return out;
};
const readU64 = (bytes: Uint8Array, offset: number) =>
  new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0);
const equal = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((x, i) => x === b[i]);
const sha512 = async (...parts: Uint8Array[]) =>
  new Uint8Array(await crypto.subtle.digest("SHA-512", concat(...parts)));
function digest(value: Uint8Array, name: string) {
  if (!(value instanceof Uint8Array) || value.length !== 64)
    throw new TypeError(`${name} must be 64 bytes.`);
  return Uint8Array.from(value);
}

function contentKey(key: CryptoKey, id: Uint8Array): GroupContentKey {
  let wiped = false;
  const params = (index: number) => {
    if (wiped) throw new Error("This content key was wiped.");
    if (!Number.isSafeInteger(index) || index < 0)
      throw new RangeError("Invalid content index.");
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, BigInt(index));
    return {
      name: "AES-GCM",
      iv,
      additionalData: concat(DOMAIN, id, u64(BigInt(index))),
    };
  };
  return {
    async seal(index, plaintext) {
      return new Uint8Array(
        await crypto.subtle.encrypt(
          params(index),
          key,
          Uint8Array.from(plaintext),
        ),
      );
    },
    async open(index, ciphertext) {
      return new Uint8Array(
        await crypto.subtle.decrypt(
          params(index),
          key,
          Uint8Array.from(ciphertext),
        ),
      );
    },
    // Key-dependent and deterministic, like the SDK's HMAC token.
    async receipt(data) {
      return sha512(
        id,
        new Uint8Array(
          await crypto.subtle.encrypt(
            params(Number.MAX_SAFE_INTEGER),
            key,
            Uint8Array.from(data),
          ),
        ),
      );
    },
    wipe() {
      wiped = true;
    },
  };
}

type Secret = {
  id: bigint;
  generation: Uint8Array;
  private: CryptoKey;
  public: Uint8Array;
};
type Held = { id: bigint; generation: Uint8Array; public: Uint8Array };
type Peer = {
  // Secrets of prekeys this browser advertised to the peer and not yet used.
  mine: Map<bigint, Secret>;
  // The peer's prekeys this browser may seal to, lowest ID first.
  held: Held[];
  heldGeneration?: Uint8Array;
  heldHighest: bigint;
};
/** Counters a test can read to check the semantics it relies on. */
export type FakeEnvelopeStats = {
  adverts: number;
  accepted: number;
  sealed: number;
  opened: number;
  unknown: number;
  verifyCalls: number;
};

async function wrapKey(
  shared: Uint8Array,
  scope: { anchor: Uint8Array; policy: Uint8Array },
  from: Uint8Array,
  to: Uint8Array,
  generation: Uint8Array,
  prekeyId: bigint,
  messageId: Uint8Array,
  prekey: Uint8Array,
  ephemeral: Uint8Array,
) {
  const transcript = await sha512(
    scope.anchor,
    scope.policy,
    from,
    to,
    generation,
    u64(prekeyId),
    messageId,
    prekey,
    ephemeral,
  );
  const ikm = await crypto.subtle.importKey(
    "raw",
    shared as Uint8Array<ArrayBuffer>,
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-512",
      salt: new Uint8Array(64),
      info: concat(DOMAIN, encoder.encode("wrap"), transcript),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
const x25519 = { name: "X25519" } as const;
async function agree(secret: CryptoKey, publicKey: Uint8Array) {
  const peer = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(publicKey),
    x25519,
    true,
    [],
  );
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "X25519", public: peer },
      secret,
      256,
    ),
  );
}
async function keyPair() {
  const pair = (await crypto.subtle.generateKey(x25519, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  return {
    private: pair.privateKey,
    public: new Uint8Array(
      await crypto.subtle.exportKey("raw", pair.publicKey),
    ),
  };
}

/** Test control: members whose prekeys this browser pretends not to hold. */
export type FakeEnvelopeControl = { hidden: Set<string> };
export async function createFakeGroupEnvelopes(
  scope: GroupEnvelopeScope,
  stats?: FakeEnvelopeStats,
  control?: FakeEnvelopeControl,
): Promise<GroupEnvelopes> {
  const anchor = digest(scope.groupAnchor, "groupAnchor");
  const policy = digest(scope.policyDigest, "policyDigest");
  const self = digest(scope.self, "self");
  const keyScope = { anchor, policy };
  // A sortable generation: milliseconds, then random bytes.
  const generation = concat(
    u64(BigInt(Date.now())),
    crypto.getRandomValues(new Uint8Array(8)),
  );
  const peers = new Map<string, Peer>();
  const nextId = new Map<string, bigint>();
  const name = (bytes: Uint8Array) => hex(bytes);
  const cache = new Map<string, GroupContentKey>();
  let destroyed = false;
  let stocked: (() => void)[] = [];
  const live = () => {
    if (destroyed) throw new Error("The group envelopes were destroyed.");
  };
  const peerOf = (bytes: Uint8Array) => {
    const name = hex(digest(bytes, "peer"));
    if (equal(bytes, self)) throw new Error("A member cannot address itself.");
    let peer = peers.get(name);
    if (!peer)
      peers.set(name, (peer = { mine: new Map(), held: [], heldHighest: 0n }));
    return peer;
  };
  const notify = () => {
    const waiting = stocked;
    stocked = [];
    for (const wake of waiting) wake();
  };
  return {
    async advertise(peerBytes, target) {
      live();
      if (target !== 2 && target !== 7) throw new RangeError("Invalid target.");
      const to = digest(peerBytes, "peer"),
        peer = peerOf(to);
      if (peer.mine.size >= target) return null;
      const count = Math.min(target, MAX_STOCK) - peer.mine.size;
      const entries: Uint8Array[] = [];
      for (let i = 0; i < count; i++) {
        // IDs rise strictly for the whole generation, across dropPeer.
        const id = nextId.get(name(to)) ?? 1n;
        nextId.set(name(to), id + 1n);
        const pair = await keyPair();
        peer.mine.set(id, { id, generation, ...pair });
        const entry = new Uint8Array(ENTRY);
        entry.set(u64(id));
        entry.set(pair.public, 8);
        entries.push(entry);
      }
      const message = concat(
        Uint8Array.of(1),
        anchor,
        policy,
        self,
        to,
        generation,
        Uint8Array.of(count),
        ...entries,
      );
      const signature = await scope.sign(message);
      const length = new Uint8Array(2);
      new DataView(length.buffer).setUint16(0, signature.length);
      if (stats) stats.adverts++;
      return concat(message, length, signature);
    },
    async acceptAdvert(fromBytes, advert, verify) {
      live();
      const from = digest(fromBytes, "from");
      const peer = peerOf(from);
      if (!(advert instanceof Uint8Array) || advert.length < HEADER + 2)
        throw new Error("Invalid advertisement size.");
      const count = advert[HEADER - 1];
      const end = HEADER + count * ENTRY;
      if (count < 1 || count > MAX_STOCK || advert.length < end + 2)
        throw new Error("Invalid advertisement size.");
      const signatureLength = new DataView(
        advert.buffer,
        advert.byteOffset + end,
        2,
      ).getUint16(0);
      if (advert.length !== end + 2 + signatureLength || !signatureLength)
        throw new Error("Invalid advertisement size.");
      const field = (offset: number, length = 64) =>
        advert.subarray(offset, offset + length);
      if (
        advert[0] !== 1 ||
        !equal(field(1), anchor) ||
        !equal(field(65), policy) ||
        !equal(field(129), from) ||
        !equal(field(193), self)
      )
        throw new Error("This advertisement belongs to another scope.");
      const message = advert.slice(0, end);
      if (stats) stats.verifyCalls++;
      if (!(await verify(message, advert.slice(end + 2))))
        throw new Error("Invalid advertisement signature.");
      live();
      const batch = field(257, 16).slice();
      const entries: Held[] = [];
      for (let i = 0; i < count; i++) {
        const entry = advert.subarray(
          HEADER + i * ENTRY,
          HEADER + (i + 1) * ENTRY,
        );
        if (entry.subarray(40).some((b) => b !== 0))
          throw new Error("Invalid advertisement entry.");
        entries.push({
          id: readU64(entry, 0),
          generation: batch,
          public: entry.slice(8, 40),
        });
      }
      const current = peer.heldGeneration;
      const newer =
        !current ||
        (!equal(current, batch) && readU64(batch, 0) >= readU64(current, 0));
      if (current && !newer && !equal(current, batch))
        throw new Error("This advertisement is from an older generation.");
      let floor = newer ? 0n : peer.heldHighest;
      for (const entry of entries) {
        if (entry.id <= floor) throw new Error("Replayed or older prekey IDs.");
        floor = entry.id;
      }
      const kept = newer ? [] : peer.held;
      if (kept.length + entries.length > MAX_STOCK)
        throw new Error("Too many unused prekeys from this member.");
      peer.held = [...kept, ...entries];
      peer.heldGeneration = batch;
      peer.heldHighest = floor;
      if (stats) stats.accepted++;
      notify();
    },
    available(peerBytes) {
      live();
      const name = hex(digest(peerBytes, "peer"));
      if (control?.hidden.has(name)) return 0;
      return peers.get(name)?.held.length ?? 0;
    },
    async sealKey(idBytes, recipients, signal) {
      live();
      const id = digest(idBytes, "id");
      if (!recipients.length) throw new Error("Choose at least one recipient.");
      const names = recipients.map((r) => hex(digest(r, "recipient")));
      if (new Set(names).size !== names.length)
        throw new Error("Duplicate recipient.");
      for (;;) {
        signal?.throwIfAborted();
        live();
        if (
          recipients.every(
            (r) => peerOf(r).held.length > 0 && !control?.hidden.has(hex(r)),
          )
        )
          break;
        await new Promise<void>((resolve, reject) => {
          const wake = () => {
            signal?.removeEventListener("abort", abort);
            resolve();
          };
          const abort = () => {
            stocked = stocked.filter((w) => w !== wake);
            reject(signal!.reason);
          };
          signal?.addEventListener("abort", abort, { once: true });
          stocked.push(wake);
        });
      }
      // Reserve every prekey before any await, so concurrent seals never share one.
      const drawn = recipients.map((r) => peerOf(r).held.shift()!);
      const raw = crypto.getRandomValues(new Uint8Array(32));
      try {
        const capsules = new Map<string, Uint8Array>();
        for (const [i, recipient] of recipients.entries()) {
          const prekey = drawn[i];
          const ephemeral = await keyPair();
          const shared = await agree(ephemeral.private, prekey.public);
          const wrapping = await wrapKey(
            shared,
            keyScope,
            self,
            digest(recipient, "recipient"),
            prekey.generation,
            prekey.id,
            id,
            prekey.public,
            ephemeral.public,
          );
          shared.fill(0);
          const nonce = crypto.getRandomValues(new Uint8Array(12));
          const wrapped = new Uint8Array(
            await crypto.subtle.encrypt(
              {
                name: "AES-GCM",
                iv: nonce,
                additionalData: concat(DOMAIN, id),
              },
              wrapping,
              raw,
            ),
          );
          const capsule = new Uint8Array(CAPSULE);
          capsule.set(u64(prekey.id));
          capsule.set(ephemeral.public, 8);
          capsule.set(nonce, CAPSULE - WRAPPED - 12);
          capsule.set(wrapped, CAPSULE - WRAPPED);
          capsules.set(names[i], capsule);
        }
        const key = await crypto.subtle.importKey(
          "raw",
          raw,
          "AES-GCM",
          false,
          ["encrypt", "decrypt"],
        );
        if (stats) stats.sealed++;
        return { key: contentKey(key, id), capsules };
      } finally {
        raw.fill(0);
      }
    },
    async openKey(fromBytes, idBytes, capsule) {
      live();
      const from = digest(fromBytes, "from"),
        id = digest(idBytes, "id");
      const cacheName = hex(from) + hex(id);
      const cached = cache.get(cacheName);
      if (cached) return cached;
      if (!(capsule instanceof Uint8Array) || capsule.length !== CAPSULE)
        throw new Error("Invalid capsule size.");
      const prekeyId = readU64(capsule, 0);
      const secret = peerOf(from).mine.get(prekeyId);
      if (!secret) {
        if (stats) stats.unknown++;
        throw new FakeGroupEnvelopeUnknownKey();
      }
      const ephemeral = capsule.slice(8, 40);
      const shared = await agree(secret.private, ephemeral);
      const wrapping = await wrapKey(
        shared,
        keyScope,
        from,
        self,
        secret.generation,
        secret.id,
        id,
        secret.public,
        ephemeral,
      );
      shared.fill(0);
      const raw = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: capsule.slice(CAPSULE - WRAPPED - 12, CAPSULE - WRAPPED),
            additionalData: concat(DOMAIN, id),
          },
          wrapping,
          capsule.slice(CAPSULE - WRAPPED),
        ),
      );
      live();
      // Single use: the secret is gone after the first successful open.
      peerOf(from).mine.delete(prekeyId);
      try {
        const key = contentKey(
          await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [
            "encrypt",
            "decrypt",
          ]),
          id,
        );
        cache.set(cacheName, key);
        if (cache.size > CACHE) cache.delete(cache.keys().next().value!);
        if (stats) stats.opened++;
        return key;
      } finally {
        raw.fill(0);
      }
    },
    release(fromBytes, idBytes) {
      cache.delete(hex(digest(fromBytes, "from")) + hex(digest(idBytes, "id")));
    },
    dropPeer(peerBytes) {
      const name = hex(digest(peerBytes, "peer"));
      peers.delete(name);
      for (const key of cache.keys())
        if (key.startsWith(name)) cache.delete(key);
    },
    destroy() {
      destroyed = true;
      peers.clear();
      cache.clear();
      notify();
    },
  };
}

/** Pass to `createDynamicGroup({ envelopes })` in tests. */
export function fakeGroupEnvelopeModule(
  stats?: FakeEnvelopeStats,
  control?: FakeEnvelopeControl,
): GroupEnvelopeModule {
  return {
    GROUP_ENVELOPE_SUITE,
    GroupEnvelopeUnknownKey: FakeGroupEnvelopeUnknownKey,
    createGroupEnvelopes: (scope) =>
      createFakeGroupEnvelopes(scope, stats, control),
  };
}
export const newFakeStats = (): FakeEnvelopeStats => ({
  adverts: 0,
  accepted: 0,
  sealed: 0,
  opened: 0,
  unknown: 0,
  verifyCalls: 0,
});
