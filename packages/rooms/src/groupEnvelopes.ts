import {
  AsyncMutex,
  x25519Dh,
  x25519Keypair,
  acquireMessageHqc,
  hkdfSha512Expand,
  hkdfSha512Extract,
  selectMessageMlKem,
  sha512,
  type LibCrypto,
  type MlKemDecapsulation,
  type MlKemEncapsulation,
  type MlKemKeyPair,
  bytesEqual,
  joinBytes,
} from "@p2party/crypto";
import { loadSessionCrypto, type SessionCryptoOptions } from "@p2party/session";
import { GROUP_ENVELOPE_SUITE } from "./groupEnvelopeApi";
import { prepareWork, type PreparedWork } from "./preparedWork";
import { randomBytes } from "@p2party/crypto";

/** The narrow KEM surface a prekey uses. Tests may wrap real backends. */
export interface PrekeyKem {
  readonly suite: {
    readonly publicKeyBytes: number;
    readonly ciphertextBytes: number;
  };
  generateKeyPair(): Promise<MlKemKeyPair>;
  encapsulate(publicKey: Uint8Array): Promise<MlKemEncapsulation>;
  decapsulate(
    ciphertext: Uint8Array,
    secretKey: Uint8Array,
  ): Promise<MlKemDecapsulation>;
}

/**
 * End-to-end envelopes for peer-hosted groups.
 *
 * Every member keeps, for each other member, a pool of single-use prekeys:
 * X25519, ML-KEM-1024 and HQC-5 v5.1.0 public keys, advertised in a batch the
 * advertiser signs with its certified group identity. A sender draws one
 * random 32-byte content key per message or file, encrypts the content once
 * and wraps the content key separately for each recipient under one unused
 * prekey of that recipient. A forwarder carries capsules it cannot open. The
 * recipient erases the prekey secret after the first successful open.
 *
 * What it does not do: the envelope gives confidentiality and binds each
 * capsule to the sender digest, the recipient, the prekey's generation and
 * identifier and the message ID, but it does not authenticate the sender or
 * the body. Callers authenticate content with their own signature over the
 * plaintext and verify it after `openKey`/`open`, before using the data.
 * Truncation of multi-part content is the caller's to detect, for example
 * with a hash of the whole object. A relay that knows a recipient's advertised
 * public keys can spend that recipient's prekeys with bogus capsules; that
 * equals dropping the messages and is recovered by the caller's re-seal path.
 *
 * A sender encapsulates to each held prekey (an ephemeral X25519 agreement,
 * ML-KEM-1024 and HQC-5) as soon as it arrives, so sealKey only derives the
 * wrap key and encrypts. At most MAX_PREPARED of these, about 1 MiB, exist at
 * once, oldest prekey of every peer first. They are wiped when used, when
 * their prekey is replaced by a newer generation, on dropPeer and on destroy.
 *
 * Generations are totally ordered: a 6-byte millisecond time, then 10 random
 * bytes, compared as time first. A member accepts from a peer only the newest
 * generation it has seen from that peer, and after `dropPeer` only a strictly
 * newer one. That floor and the replay high-water mark last for the life of
 * the instance. Dropping a peer also starts a new generation toward it. A
 * newer generation from a peer wipes this member's prekeys toward it, except
 * the first one after this member dropped it, which answers the drop.
 */
export { GROUP_ENVELOPE_SUITE };

export interface GroupEnvelopeScope {
  /** 64 bytes: the certified genesis anchor. */
  groupAnchor: Uint8Array;
  /** 64 bytes: SHA-512 of the certified message policy encoding. */
  policyDigest: Uint8Array;
  /** 64 bytes: SHA-512 digest identifying this member in the group. */
  self: Uint8Array;
  /** This member's certified group signing identity. */
  sign(message: Uint8Array): Promise<Uint8Array>;
}

export interface GroupContentKey {
  /** AES-256-GCM. Nonce = 4 zero bytes || u64 big-endian index; AAD = domain || id || u64(index). */
  seal(index: number, plaintext: Uint8Array): Promise<Uint8Array>;
  open(index: number, ciphertext: Uint8Array): Promise<Uint8Array>;
  /**
   * A 64-byte receipt token: HMAC-SHA-512 of `data` under
   * HKDF-SHA-512(content key, info = "p2party/one-room/receipt/v1" || id).
   * Only the sender and the recipients of this key can make one, so a member
   * that forwards the envelope cannot forge it. With one key per recipient
   * the token is that recipient's alone.
   */
  receipt(data: Uint8Array): Promise<Uint8Array>;
  wipe(): void;
}

/** The capsule names a prekey this browser no longer holds. */
export class GroupEnvelopeUnknownKey extends Error {
  constructor(
    message = "The capsule names a prekey this browser no longer holds",
  ) {
    super(message);
    this.name = "GroupEnvelopeUnknownKey";
  }
}

export interface GroupEnvelopes {
  /** A signed batch of fresh prekeys addressed to `peer`, enough to bring its unused stock to `target` (2 or 7;
   *  1 for a one-time admission prekey at a door). Returns null when the peer already holds at least `target`
   *  unused ones. At most 7 outstanding per peer. */
  advertise(peer: Uint8Array, target: 1 | 2 | 7): Promise<Uint8Array | null>;
  /** Verify (via `verify`, the sender's certified identity) and store an advertisement addressed to this member.
   *  Rejects: wrong scope or addressee, replayed or older identifiers, more than 7 unused, bad sizes. A batch from a
   *  new generation (the peer reloaded) replaces that peer's older unused prekeys. */
  acceptAdvert(
    from: Uint8Array,
    advert: Uint8Array,
    verify: (message: Uint8Array, signature: Uint8Array) => Promise<boolean>,
  ): Promise<void>;
  available(peer: Uint8Array): number;
  /** Draw a content key and wrap it for every recipient, consuming one unused prekey of each.
   *  Waits (abortable) while any recipient's pool is empty. `id` (64 bytes) is bound into every capsule. */
  sealKey(
    id: Uint8Array,
    recipients: readonly Uint8Array[],
    signal?: AbortSignal,
  ): Promise<{
    key: GroupContentKey;
    /** Keyed by the lowercase hex member digest. */
    capsules: Map<string, Uint8Array>;
  }>;
  /** Unwrap this member's capsule. Wipes the prekey secret on success. The same (from, id) opened again
   *  returns the cached key until `release(from, id)`; cache bounded (256 entries, oldest dropped). */
  openKey(
    from: Uint8Array,
    id: Uint8Array,
    capsule: Uint8Array,
  ): Promise<GroupContentKey>;
  release(from: Uint8Array, id: Uint8Array): void;
  /** Left or removed: wipe everything about that peer. */
  dropPeer(peer: Uint8Array): void;
  /** Wipe all secrets. */
  destroy(): void;
}

const text = new TextEncoder();
const DOMAIN = text.encode("p2party/group-envelope/v1");
const WRAP = text.encode("wrap");
const RECEIPT = text.encode("p2party/one-room/receipt/v1");
const VERSION = 1;
const DIGEST_BYTES = 64;
const GENERATION_BYTES = 16;
const ID_BYTES = 8;
const X25519_BYTES = 32;
const AES_NONCE_BYTES = 12;
const CONTENT_KEY_BYTES = 32;
const WRAPPED_BYTES = CONTENT_KEY_BYTES + 16;
const MAX_STOCK = 7;
const OPEN_CACHE = 256;
/** Precomputed encapsulations held at once, each about 16 KiB. */
const MAX_PREPARED = 64;
/** A generation more than five minutes ahead of this clock is refused. */
const MAX_GENERATION_SKEW_MS = 5 * 60_000;
const MAX_SIGNATURE_BYTES = 0xffff;
/** version ‖ groupAnchor ‖ policyDigest ‖ from ‖ to ‖ generation ‖ count. */
const ADVERT_HEADER_BYTES = 1 + 4 * DIGEST_BYTES + GENERATION_BYTES + 1;

const u64 = (value: bigint | number): Uint8Array => {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value));
  return bytes;
};
const readU64 = (bytes: Uint8Array, offset: number): bigint =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(
    offset,
  );
const digestOf = (value: unknown, name: string): Uint8Array<ArrayBuffer> => {
  if (!(value instanceof Uint8Array) || value.length !== DIGEST_BYTES)
    throw new TypeError(`${name} must be a 64-byte digest`);
  return Uint8Array.from(value);
};
const requireIndex = (index: number): void => {
  if (!Number.isSafeInteger(index) || index < 0)
    throw new RangeError("Invalid group content index");
};

/**
 * A content key. Every index has one plaintext: a second, different
 * plaintext under the same index would reuse its AES-GCM nonce, so the
 * sender's key refuses it. A received key only opens.
 */
const contentKey = async (
  raw: Uint8Array,
  id: Uint8Array,
  sender: boolean,
): Promise<GroupContentKey> => {
  let key: CryptoKey | null = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(raw),
    "AES-GCM",
    false,
    ["encrypt", "decrypt"],
  );
  const receiptSecret = await hkdfSha512Expand(
    await hkdfSha512Extract(DOMAIN, raw),
    joinBytes(RECEIPT, id),
    64,
  );
  let receipts: CryptoKey | null = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(receiptSecret),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"],
  );
  receiptSecret.fill(0);
  const messageId = Uint8Array.from(id);
  const sealed = new Map<number, Uint8Array>();
  const params = (index: number): AesGcmParams => {
    requireIndex(index);
    const iv = new Uint8Array(AES_NONCE_BYTES);
    new DataView(iv.buffer).setBigUint64(4, BigInt(index));
    return {
      name: "AES-GCM",
      iv,
      additionalData: joinBytes(DOMAIN, messageId, u64(index)),
    };
  };
  const active = (): CryptoKey => {
    if (!key) throw new Error("This group content key was wiped");
    return key;
  };
  return {
    async seal(index, plaintext) {
      if (!sender) throw new Error("A received group content key cannot seal");
      const iv = params(index);
      const body = Uint8Array.from(plaintext);
      const fingerprint = (await sha512(body)).subarray(0, 32);
      const previous = sealed.get(index);
      if (previous && !bytesEqual(previous, fingerprint))
        throw new Error("This index already sealed different content");
      // Recorded before the encryption yields: a concurrent seal of other
      // content under this index is refused, never encrypted.
      sealed.set(index, fingerprint);
      try {
        return new Uint8Array(await crypto.subtle.encrypt(iv, active(), body));
      } finally {
        body.fill(0);
      }
    },
    async open(index, ciphertext) {
      const iv = params(index);
      return new Uint8Array(
        await crypto.subtle.decrypt(iv, active(), Uint8Array.from(ciphertext)),
      );
    },
    async receipt(data) {
      if (!receipts) throw new Error("This group content key was wiped");
      return new Uint8Array(
        await crypto.subtle.sign("HMAC", receipts, Uint8Array.from(data)),
      );
    },
    wipe() {
      key = null;
      receipts = null;
      sealed.clear();
    },
  };
};

const x25519 = { name: "X25519" } as const;
const x25519Agree = async (
  secret: CryptoKey | Uint8Array,
  publicKey: Uint8Array,
  module: LibCrypto,
): Promise<Uint8Array> => {
  if (secret instanceof Uint8Array) return x25519Dh(secret, publicKey, module);
  const peer = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(publicKey),
    x25519,
    true,
    [],
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "X25519", public: peer },
      secret,
      256,
    ),
  );
  // RFC 7748 §6.1: an all-zero result means a low-order public key.
  if (!shared.some(Boolean)) throw new Error("Invalid X25519 public key");
  return shared;
};
const x25519Pair = async (
  module: LibCrypto,
): Promise<{
  secret: CryptoKey | Uint8Array;
  publicKey: Uint8Array;
}> => {
  try {
    const pair = (await crypto.subtle.generateKey(x25519, false, [
      "deriveBits",
    ])) as CryptoKeyPair;
    return {
      secret: pair.privateKey,
      publicKey: new Uint8Array(
        await crypto.subtle.exportKey("raw", pair.publicKey),
      ),
    };
  } catch (cause) {
    if (!(cause instanceof DOMException) || cause.name !== "NotSupportedError")
      throw cause;
    const { publicKey, secretKey } = x25519Keypair(module);
    return { publicKey, secret: secretKey };
  }
};

interface OwnPrekey {
  readonly id: bigint;
  /** The generation this prekey was advertised under. */
  readonly generation: Uint8Array;
  x25519: CryptoKey | Uint8Array | null;
  readonly pairs: MlKemKeyPair[];
  /** x25519 ‖ ML-KEM-1024 ‖ HQC-5 public keys, as advertised. */
  publicKeys: Uint8Array;
}
interface HeldPrekey {
  readonly id: bigint;
  readonly generation: Uint8Array;
  readonly publicKeys: Uint8Array;
  /** Encapsulations to these public keys, computed in the background. */
  prepared?: PreparedWork<Encapsulated>;
}
/** An ephemeral X25519 agreement and the two KEM encapsulations to one prekey. */
interface Encapsulated {
  readonly x25519Secret: Uint8Array;
  readonly encapsulations: MlKemEncapsulation[];
  /** Ephemeral X25519 public key ‖ ML-KEM ciphertext ‖ HQC ciphertext. */
  readonly ciphertexts: Uint8Array;
}
const wipeEncapsulated = ({
  x25519Secret,
  encapsulations,
}: Encapsulated): void => {
  x25519Secret.fill(0);
  for (const encapsulation of encapsulations) encapsulation.destroy();
};
interface PeerState {
  readonly digest: Uint8Array;
  /** Prekeys this browser advertised to the peer and has not consumed. */
  readonly mine: Map<bigint, OwnPrekey>;
  /** The peer's unused prekeys, oldest first. */
  held: HeldPrekey[];
}
/** The newest generation accepted from a peer, kept for the instance's life. */
interface PeerRecord {
  generation: Uint8Array;
  /** The highest identifier accepted in that generation. */
  highest: bigint;
  /** Set by dropPeer: only a strictly newer generation is accepted. */
  dropped: boolean;
}
interface Waiter {
  readonly names: readonly string[];
  wake(): void;
  fail(reason: unknown): void;
}

export interface GroupEnvelopeOptions {
  /** ML-KEM-1024 then HQC-5. Production omits this and selects both. */
  readonly kems?: readonly [PrekeyKem, PrekeyKem];
  /** Tests: false encapsulates inside sealKey instead of on arrival. */
  readonly precompute?: boolean;
}

/** 6-byte big-endian milliseconds. */
const generationTime = (generation: Uint8Array): number =>
  generation[0] * 2 ** 40 +
  new DataView(
    generation.buffer,
    generation.byteOffset,
    generation.byteLength,
  ).getUint32(1) *
    2 ** 8 +
  generation[5];
/** Total order: time first, then the random tail byte by byte. */
const compareGenerations = (a: Uint8Array, b: Uint8Array): number => {
  for (let i = 0; i < GENERATION_BYTES; i++)
    if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
};
/** A generation strictly after `after`, at or after this clock. */
const newGeneration = (after?: Uint8Array): Uint8Array => {
  const time = Math.max(Date.now(), after ? generationTime(after) + 1 : 0);
  const generation = new Uint8Array(GENERATION_BYTES);
  generation[0] = Math.floor(time / 2 ** 40) & 0xff;
  new DataView(generation.buffer).setUint32(
    1,
    Math.floor(time / 2 ** 8) % 2 ** 32,
  );
  generation[5] = time % 2 ** 8;
  crypto.getRandomValues(generation.subarray(6));
  return generation;
};

/**
 * Envelopes for one member of one group over an already-loaded WASM module.
 * `createGroupEnvelopes` loads the pinned module.
 */
export async function openGroupEnvelopes(
  module: LibCrypto,
  scope: GroupEnvelopeScope,
  options: GroupEnvelopeOptions = {},
): Promise<GroupEnvelopes> {
  if (!scope || typeof scope !== "object" || typeof scope.sign !== "function")
    throw new TypeError("A group envelope scope with sign() is required");
  const anchor = digestOf(scope.groupAnchor, "groupAnchor");
  const policy = digestOf(scope.policyDigest, "policyDigest");
  const self = digestOf(scope.self, "self");
  const selfName = self.toHex();
  const sign = scope.sign.bind(scope);

  let release = (): void => {};
  let kems: readonly PrekeyKem[];
  if (options.kems) kems = options.kems;
  else {
    const hqc = await acquireMessageHqc(module);
    release = hqc.release;
    kems = [selectMessageMlKem(module), hqc.backend];
  }
  const kemPublicBytes = kems.map((kem) => kem.suite.publicKeyBytes);
  const kemCiphertextBytes = kems.map((kem) => kem.suite.ciphertextBytes);
  if (
    kemPublicBytes.join() !== "1568,7237" ||
    kemCiphertextBytes.join() !== "1568,14421"
  ) {
    release();
    throw new Error("Group envelopes require ML-KEM-1024 and HQC-5");
  }
  const publicBytes = X25519_BYTES + 1568 + 7237;
  const entryBytes = ID_BYTES + publicBytes;
  const ciphertextBytes = X25519_BYTES + 1568 + 14421;
  const capsuleBytes =
    ID_BYTES + ciphertextBytes + AES_NONCE_BYTES + WRAPPED_BYTES;

  // A reload makes a newer generation, so a peer tells its replacement from
  // a replay. Dropping a peer starts a newer one toward that peer only.
  const generation = newGeneration();
  const startedAt = generationTime(generation);
  const generations = new Map<string, Uint8Array>();
  const generationFor = (name: string): Uint8Array =>
    generations.get(name) ?? generation;
  const peers = new Map<string, PeerState>();
  const records = new Map<string, PeerRecord>();
  const cache = new Map<string, GroupContentKey>();
  const opening = new Map<string, AsyncMutex>();
  const waiters = new Set<Waiter>();
  // Adverts, outgoing batches and capsule opens use separate locks: a burst
  // of HQC decapsulations never holds an incoming or outgoing advert.
  const accepting = new AsyncMutex();
  const advertising = new AsyncMutex();
  // Identifiers rise from the generation's millisecond time, 65,536 per
  // millisecond: a capsule sealed to an earlier instance of this member can
  // never name one of this instance's prekeys, so it reads as an unknown key
  // (re-seal), not as a capsule that fails to authenticate.
  let nextId = BigInt(startedAt) << 16n;
  let closed = false;
  const precompute = options.precompute ?? true;
  let preparedCount = 0;

  const requireOpen = (): void => {
    if (closed) throw new Error("The group envelopes were destroyed");
  };
  const peerName = (value: unknown, name: string): string => {
    const bytes = digestOf(value, name);
    const peer = bytes.toHex();
    if (peer === selfName) throw new Error("A member cannot address itself");
    return peer;
  };
  const stateFor = (name: string): PeerState => {
    let state = peers.get(name);
    if (!state) {
      const digest = new Uint8Array(DIGEST_BYTES);
      for (let i = 0; i < DIGEST_BYTES; i++)
        digest[i] = parseInt(name.slice(2 * i, 2 * i + 2), 16);
      state = { digest, mine: new Map(), held: [] };
      peers.set(name, state);
    }
    return state;
  };
  const wipeOwn = (prekey: OwnPrekey): void => {
    for (const pair of prekey.pairs) pair.destroy();
    if (prekey.x25519 instanceof Uint8Array) prekey.x25519.fill(0);
    prekey.x25519 = null;
  };
  const wakeAll = (): void => {
    for (const waiter of [...waiters]) waiter.wake();
  };
  const failWaiters = (error: Error, name?: string): void => {
    for (const waiter of [...waiters])
      if (name === undefined || waiter.names.includes(name)) waiter.fail(error);
  };
  /** Take a held prekey's precomputed work, if any, out of the count. */
  const detach = (
    prekey: HeldPrekey,
  ): PreparedWork<Encapsulated> | undefined => {
    const work = prekey.prepared;
    if (work) {
      prekey.prepared = undefined;
      preparedCount--;
    }
    return work;
  };
  const discard = (prekeys: readonly HeldPrekey[]): void => {
    for (const prekey of prekeys) detach(prekey)?.cancel();
  };
  const lockFor = (name: string): AsyncMutex => {
    let lock = opening.get(name);
    if (!lock) opening.set(name, (lock = new AsyncMutex()));
    return lock;
  };

  /**
   * The wrap key for one capsule (spec "Wire formats"):
   * HKDF-SHA-512(salt = 64 zero bytes, ikm = ssX25519 ‖ ssMlkem ‖ ssHqc,
   * info = domain ‖ "wrap" ‖ SHA-512(groupAnchor ‖ policyDigest ‖ from ‖ to ‖
   * generation ‖ id ‖ messageId ‖ three public keys ‖ three ciphertexts), 32).
   */
  const wrapKey = async (
    secrets: readonly Uint8Array[],
    from: Uint8Array,
    to: Uint8Array,
    prekeyGeneration: Uint8Array,
    prekeyId: bigint,
    messageId: Uint8Array,
    publicKeys: Uint8Array,
    ciphertexts: Uint8Array,
  ): Promise<CryptoKey> => {
    const transcript = await sha512(
      joinBytes(
        anchor,
        policy,
        from,
        to,
        prekeyGeneration,
        u64(prekeyId),
        messageId,
        publicKeys,
        ciphertexts,
      ),
    );
    const ikm = joinBytes(...secrets);
    let prk: Uint8Array | undefined;
    let okm: Uint8Array | undefined;
    try {
      prk = await hkdfSha512Extract(new Uint8Array(64), ikm);
      okm = await hkdfSha512Expand(
        prk,
        joinBytes(DOMAIN, WRAP, transcript),
        32,
      );
      return await crypto.subtle.importKey(
        "raw",
        Uint8Array.from(okm),
        "AES-GCM",
        false,
        ["encrypt", "decrypt"],
      );
    } finally {
      ikm.fill(0);
      prk?.fill(0);
      okm?.fill(0);
    }
  };

  /** The message-independent half of a capsule: every shared secret. */
  const encapsulate = async (publicKeys: Uint8Array): Promise<Encapsulated> => {
    const ephemeral = await x25519Pair(module);
    let x25519Secret: Uint8Array | undefined;
    const encapsulations: MlKemEncapsulation[] = [];
    try {
      x25519Secret = await x25519Agree(
        ephemeral.secret,
        publicKeys.subarray(0, X25519_BYTES),
        module,
      );
      let offset = X25519_BYTES;
      for (const [index, kem] of kems.entries()) {
        const end = offset + kemPublicBytes[index];
        encapsulations.push(
          await kem.encapsulate(publicKeys.subarray(offset, end)),
        );
        offset = end;
      }
      return {
        x25519Secret,
        encapsulations,
        ciphertexts: joinBytes(
          ephemeral.publicKey,
          ...encapsulations.map((encapsulation) => encapsulation.ciphertext),
        ),
      };
    } catch (error) {
      x25519Secret?.fill(0);
      for (const encapsulation of encapsulations) encapsulation.destroy();
      throw error;
    } finally {
      if (ephemeral.secret instanceof Uint8Array) ephemeral.secret.fill(0);
    }
  };

  /** Precompute for held prekeys up to MAX_PREPARED, oldest of every peer first. */
  const topUp = (): void => {
    if (closed || !precompute) return;
    for (let depth = 0; depth < MAX_STOCK; depth++)
      for (const state of peers.values()) {
        if (preparedCount >= MAX_PREPARED) return;
        const prekey = state.held.at(depth);
        if (!prekey || prekey.prepared) continue;
        const { publicKeys } = prekey;
        prekey.prepared = prepareWork(
          () => encapsulate(publicKeys),
          wipeEncapsulated,
        );
        preparedCount++;
      }
  };

  /** Wrap `raw` for one recipient under one of its held prekeys. */
  const wrapFor = async (
    to: Uint8Array,
    prekey: HeldPrekey,
    messageId: Uint8Array,
    raw: Uint8Array,
  ): Promise<Uint8Array> => {
    // Detached before the first await: only this capsule can use it.
    const ready = detach(prekey);
    let material: Encapsulated | null = null;
    try {
      material =
        (await ready?.take()) ?? (await encapsulate(prekey.publicKeys));
      const { ciphertexts } = material;
      const key = await wrapKey(
        [
          material.x25519Secret,
          ...material.encapsulations.map(
            (encapsulation) => encapsulation.sharedSecret,
          ),
        ],
        self,
        to,
        prekey.generation,
        prekey.id,
        messageId,
        prekey.publicKeys,
        ciphertexts,
      );
      const nonce = randomBytes(AES_NONCE_BYTES);
      const wrapped = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: nonce,
            additionalData: joinBytes(DOMAIN, messageId),
          },
          key,
          Uint8Array.from(raw),
        ),
      );
      return joinBytes(u64(prekey.id), ciphertexts, nonce, wrapped);
    } finally {
      if (material) wipeEncapsulated(material);
    }
  };

  /**
   * Check an advert's generation, identifiers and stock against the current
   * state, without changing it.
   */
  const admit = (
    name: string,
    batch: Uint8Array,
    ids: readonly bigint[],
  ): { replace: boolean; newer: boolean } => {
    if (generationTime(batch) > Date.now() + MAX_GENERATION_SKEW_MS)
      throw new Error("The advertisement is from a future generation");
    const record = records.get(name);
    let kept = 0;
    let replace = true;
    let newer = false;
    if (record) {
      const order = compareGenerations(batch, record.generation);
      if (order < 0)
        throw new Error("The advertisement is from an older generation");
      if (order === 0) {
        if (record.dropped)
          throw new Error(
            "The advertisement is not newer than the dropped generation",
          );
        if (ids[0] <= record.highest)
          throw new Error("The advertisement replays older prekey identifiers");
        kept = peers.get(name)?.held.length ?? 0;
        replace = false;
      } else newer = true;
    }
    if (kept + ids.length > MAX_STOCK)
      throw new Error("The advertisement exceeds seven unused prekeys");
    return { replace, newer };
  };

  return {
    async advertise(peer, target) {
      requireOpen();
      if (target !== 1 && target !== 2 && target !== 7)
        throw new RangeError("The prekey target must be 1, 2 or 7");
      const name = peerName(peer, "peer");
      return advertising.runExclusive(async () => {
        requireOpen();
        const state = stateFor(name);
        if (state.mine.size >= target) return null;
        const count = target - state.mine.size;
        const batch = generationFor(name);
        const fresh: OwnPrekey[] = [];
        try {
          for (let i = 0; i < count; i++) {
            const x = await x25519Pair(module);
            const prekey: OwnPrekey = {
              id: ++nextId,
              generation: batch,
              x25519: x.secret,
              pairs: [],
              publicKeys: new Uint8Array(0),
            };
            fresh.push(prekey);
            for (const kem of kems) {
              requireOpen();
              prekey.pairs.push(await kem.generateKeyPair());
            }
            prekey.publicKeys = joinBytes(
              x.publicKey,
              ...prekey.pairs.map((pair) => pair.publicKey),
            );
          }
          const message = joinBytes(
            Uint8Array.of(VERSION),
            anchor,
            policy,
            self,
            state.digest,
            batch,
            Uint8Array.of(count),
            ...fresh.map((prekey) =>
              joinBytes(u64(prekey.id), prekey.publicKeys),
            ),
          );
          const signature = await sign(Uint8Array.from(message));
          if (
            !(signature instanceof Uint8Array) ||
            signature.length < 1 ||
            signature.length > MAX_SIGNATURE_BYTES
          )
            throw new Error("The group signature has an invalid size");
          requireOpen();
          if (peers.get(name) !== state)
            throw new Error("The member was dropped during advertisement");
          for (const prekey of fresh) state.mine.set(prekey.id, prekey);
          fresh.length = 0;
          const length = new Uint8Array(2);
          new DataView(length.buffer).setUint16(0, signature.length);
          return joinBytes(message, length, signature);
        } finally {
          for (const prekey of fresh) wipeOwn(prekey);
        }
      });
    },

    async acceptAdvert(from, advert, verify) {
      requireOpen();
      const name = peerName(from, "from");
      const sender = digestOf(from, "from");
      if (typeof verify !== "function")
        throw new TypeError("A signature verifier is required");
      if (!(advert instanceof Uint8Array))
        throw new TypeError("The advertisement must be bytes");
      const bytes = Uint8Array.from(advert);
      if (bytes.length < ADVERT_HEADER_BYTES + entryBytes + 2)
        throw new Error("The advertisement has an invalid size");
      const count = bytes[ADVERT_HEADER_BYTES - 1];
      const end = ADVERT_HEADER_BYTES + count * entryBytes;
      if (count < 1 || count > MAX_STOCK || bytes.length < end + 3)
        throw new Error("The advertisement has an invalid size");
      const signatureBytes = new DataView(
        bytes.buffer,
        bytes.byteOffset + end,
        2,
      ).getUint16(0);
      if (signatureBytes < 1 || bytes.length !== end + 2 + signatureBytes)
        throw new Error("The advertisement has an invalid size");
      const field = (offset: number, length = DIGEST_BYTES) =>
        bytes.subarray(offset, offset + length);
      if (
        bytes[0] !== VERSION ||
        !bytesEqual(field(1), anchor) ||
        !bytesEqual(field(65), policy) ||
        !bytesEqual(field(129), sender) ||
        !bytesEqual(field(193), self)
      )
        throw new Error("The advertisement belongs to another scope");
      const batch = field(257, GENERATION_BYTES).slice();
      const ids: bigint[] = [];
      const entries: HeldPrekey[] = [];
      for (let i = 0; i < count; i++) {
        const offset = ADVERT_HEADER_BYTES + i * entryBytes;
        const id = readU64(bytes, offset);
        if (id === 0n || (ids.length && id <= ids[ids.length - 1]))
          throw new Error("Prekey identifiers must rise strictly");
        ids.push(id);
        entries.push({
          id,
          generation: batch,
          publicKeys: bytes.slice(offset + ID_BYTES, offset + entryBytes),
        });
      }
      const message = bytes.slice(0, end);
      const signature = bytes.slice(end + 2);
      await accepting.runExclusive(async () => {
        requireOpen();
        admit(name, batch, ids);
        if ((await verify(message, signature)) !== true)
          throw new Error("The advertisement signature is invalid");
        requireOpen();
        // The state may have moved while the signature was checked.
        const { replace, newer } = admit(name, batch, ids);
        const state = stateFor(name);
        // A newer generation means the peer reloaded or reset this pair and
        // lost every prekey it held from this member: forget ours toward it,
        // so the next advertise() makes a fresh batch. Unless this member
        // dropped the peer since its last batch: the peer's newer generation
        // then answers that drop, and what this member made after it is
        // what the peer holds. (A peer that reloaded since is a new instance,
        // which the room drops again first: groupEnvelopeSession.ts.)
        if (newer && !records.get(name)?.dropped) {
          for (const prekey of state.mine.values()) wipeOwn(prekey);
          state.mine.clear();
        }
        if (replace) discard(state.held);
        state.held = replace ? entries : [...state.held, ...entries];
        records.set(name, {
          generation: batch,
          highest: ids[ids.length - 1],
          dropped: false,
        });
      });
      topUp();
      wakeAll();
    },

    available(peer) {
      requireOpen();
      return peers.get(peerName(peer, "peer"))?.held.length ?? 0;
    },

    async sealKey(id, recipients, signal) {
      requireOpen();
      const messageId = digestOf(id, "id");
      if (!Array.isArray(recipients) || recipients.length === 0)
        throw new Error("Choose at least one recipient");
      const names = recipients.map((recipient) =>
        peerName(recipient, "recipient"),
      );
      if (new Set(names).size !== names.length)
        throw new Error("Duplicate group recipient");
      for (;;) {
        requireOpen();
        signal?.throwIfAborted();
        if (names.every((name) => (peers.get(name)?.held.length ?? 0) > 0))
          break;
        await new Promise<void>((resolve, reject) => {
          const abort = (): void => waiter.fail(signal?.reason);
          const settle = (): void => {
            waiters.delete(waiter);
            signal?.removeEventListener("abort", abort);
          };
          const waiter: Waiter = {
            names,
            wake: () => {
              settle();
              resolve();
            },
            fail: (error) => {
              settle();
              reject(error);
            },
          };
          waiters.add(waiter);
          signal?.addEventListener("abort", abort, { once: true });
        });
      }
      // Reserve one prekey of every recipient before any await, so two
      // concurrent seals never share one.
      const states = names.map((name) => peers.get(name)!);
      const drawn = states.map((state) => state.held.shift()!);
      const raw = randomBytes(CONTENT_KEY_BYTES);
      try {
        const wrapped = await Promise.all(
          states.map((state, i) =>
            wrapFor(state.digest, drawn[i], messageId, raw),
          ),
        );
        requireOpen();
        const capsules = new Map<string, Uint8Array>();
        names.forEach((name, i) => capsules.set(name, wrapped[i]));
        const key = await contentKey(raw, messageId, true);
        drawn.length = 0;
        return { key, capsules };
      } finally {
        // The drawn prekeys' slots go to the next held ones.
        topUp();
        raw.fill(0);
        // Nothing left this call: an unused reservation goes back.
        let returned = false;
        drawn.forEach((prekey, i) => {
          const state = states[i];
          const record = records.get(names[i]);
          if (
            !closed &&
            peers.get(names[i]) === state &&
            record &&
            !record.dropped &&
            bytesEqual(record.generation, prekey.generation)
          ) {
            state.held.unshift(prekey);
            returned = true;
          }
        });
        if (returned) {
          topUp();
          wakeAll();
        }
      }
    },

    async openKey(from, id, capsule) {
      requireOpen();
      const name = peerName(from, "from");
      const sender = digestOf(from, "from");
      const messageId = digestOf(id, "id");
      const cacheName = name + messageId.toHex();
      const hit = cache.get(cacheName);
      if (hit) return hit;
      if (!(capsule instanceof Uint8Array) || capsule.length !== capsuleBytes)
        throw new Error("The group capsule has an invalid size");
      const bytes = Uint8Array.from(capsule);
      const prekeyId = readU64(bytes, 0);
      // Opens from one sender run one at a time, so one prekey can never
      // open two messages. Adverts and seals do not wait for them.
      return lockFor(name).runExclusive(async () => {
        requireOpen();
        const again = cache.get(cacheName);
        if (again) return again;
        const state = peers.get(name);
        const prekey = state?.mine.get(prekeyId);
        if (!state || !prekey?.x25519) throw new GroupEnvelopeUnknownKey();
        const ciphertexts = bytes.subarray(
          ID_BYTES,
          ID_BYTES + ciphertextBytes,
        );
        const nonce = bytes.subarray(
          ID_BYTES + ciphertextBytes,
          ID_BYTES + ciphertextBytes + AES_NONCE_BYTES,
        );
        const wrapped = bytes.subarray(capsuleBytes - WRAPPED_BYTES);
        const secrets: Uint8Array[] = [];
        const decapsulations: MlKemDecapsulation[] = [];
        let raw: Uint8Array | undefined;
        try {
          try {
            secrets.push(
              await x25519Agree(
                prekey.x25519,
                ciphertexts.subarray(0, X25519_BYTES),
                module,
              ),
            );
            let offset = X25519_BYTES;
            for (const [index, kem] of kems.entries()) {
              const end = offset + kemCiphertextBytes[index];
              const decapsulation = await kem.decapsulate(
                ciphertexts.subarray(offset, end),
                prekey.pairs[index].secretKey,
              );
              decapsulations.push(decapsulation);
              secrets.push(decapsulation.sharedSecret);
              offset = end;
            }
            const key = await wrapKey(
              secrets,
              sender,
              self,
              prekey.generation,
              prekeyId,
              messageId,
              prekey.publicKeys,
              ciphertexts,
            );
            raw = new Uint8Array(
              await crypto.subtle.decrypt(
                {
                  name: "AES-GCM",
                  iv: Uint8Array.from(nonce),
                  additionalData: joinBytes(DOMAIN, messageId),
                },
                key,
                Uint8Array.from(wrapped),
              ),
            );
          } catch {
            requireOpen();
            if (
              peers.get(name) !== state ||
              state.mine.get(prekeyId) !== prekey
            )
              throw new GroupEnvelopeUnknownKey();
            // A capsule that fails to authenticate leaves the prekey unused.
            throw new Error("The group capsule failed to authenticate");
          }
          requireOpen();
          if (peers.get(name) !== state || state.mine.get(prekeyId) !== prekey)
            throw new GroupEnvelopeUnknownKey();
          if (raw.length !== CONTENT_KEY_BYTES)
            throw new Error("The group capsule failed to authenticate");
          // Single use: the secret is gone after the first successful open.
          state.mine.delete(prekeyId);
          wipeOwn(prekey);
          const opened = await contentKey(raw, messageId, false);
          cache.set(cacheName, opened);
          while (cache.size > OPEN_CACHE) {
            const oldest = cache.keys().next().value;
            if (oldest === undefined) break;
            cache.delete(oldest);
          }
          return opened;
        } finally {
          secrets[0]?.fill(0);
          for (const decapsulation of decapsulations) decapsulation.destroy();
          raw?.fill(0);
        }
      });
    },

    release(from, id) {
      const name = peerName(from, "from");
      cache.delete(name + digestOf(id, "id").toHex());
    },

    dropPeer(peer) {
      const name = peerName(peer, "peer");
      if (closed) return;
      const state = peers.get(name);
      if (state) {
        for (const prekey of state.mine.values()) wipeOwn(prekey);
        state.mine.clear();
        discard(state.held);
        state.held = [];
        peers.delete(name);
        topUp();
      }
      // The floor stays: from now on only a strictly newer generation of
      // this peer is accepted. This side starts a newer one toward it, so
      // its next batch replaces whatever the peer still holds from us.
      const record = records.get(name);
      if (record) record.dropped = true;
      generations.set(name, newGeneration(generationFor(name)));
      opening.delete(name);
      for (const key of [...cache.keys()])
        if (key.startsWith(name)) cache.delete(key);
      failWaiters(new Error("The member left the group"), name);
    },

    destroy() {
      if (closed) return;
      closed = true;
      for (const state of peers.values()) {
        for (const prekey of state.mine.values()) wipeOwn(prekey);
        state.mine.clear();
        discard(state.held);
        state.held = [];
      }
      peers.clear();
      records.clear();
      generations.clear();
      cache.clear();
      opening.clear();
      release();
      failWaiters(new Error("The group envelopes were destroyed"));
    },
  };
}

/**
 * End-to-end envelopes for peer-hosted groups: a fresh X25519 + ML-KEM-1024 +
 * HQC-5 secret per message and recipient, under single-use prekeys each
 * member advertises in batches signed with its certified group identity.
 */
export const createGroupEnvelopes = async (
  scope: GroupEnvelopeScope,
  // `wasmBinary` makes it work offline: those bytes build the module and the
  // HQC worker, and no loader or network is used.
  options?: SessionCryptoOptions,
): Promise<GroupEnvelopes> =>
  openGroupEnvelopes(await loadSessionCrypto(options), scope);
