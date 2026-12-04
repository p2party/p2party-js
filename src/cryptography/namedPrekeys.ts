import { selectMessageMlKem } from "./nativeMessageMlKem";
import { acquireMessageHqc } from "./messageKemWorker";
import { aesOpen, aesSeal, importAes } from "./messageControlAead";
import { prepareWork, type PreparedWork } from "./preparedWork";
import {
  concatBytes,
  hkdfSha512Expand,
  hkdfSha512Extract,
  sha512,
} from "./webCryptoSha512";
import { waitWithTransferAbort } from "../handlers/transferAbort";
import { AsyncMutex } from "../utils/mutex";
import {
  NAMED_PREKEY_START_BYTES,
  RATCHET_ROOT_SUITE_MLKEM1024,
} from "../utils/constants";
import type { ConfirmedMessagePolicy } from "./confirmedMessageChannel";
import type { LibCrypto } from "./libcrypto";
import type {
  MlKemDecapsulation,
  MlKemEncapsulation,
  MlKemKeyPair,
} from "./mlkem";
import type { PqMessageKeyContext } from "./pqMessageKey";

/**
 * Named-room per-message post-quantum prekeys (owner decision D27).
 *
 * Each member keeps, per authenticated edge and direction, a small pool of
 * single-use ML-KEM-1024 + HQC-5 key pairs and advertises their public keys to
 * the peer over the authenticated control channel. A sender encapsulates to
 * one unused advertised pair and carries both ciphertexts with the message's
 * first cell. The receiver opens that capsule into a candidate, and consumes
 * and erases the pair only after a data cell has authenticated and verified
 * under the resulting key. An empty pool makes the sender wait. Pool secrets
 * are ephemeral: they are never serialized and die with the edge.
 *
 * The room's signed suite stays "mlkem1024-hqc5-v510-v1" (ML-KEM-1024 and
 * HQC-5 per message). This mechanism label is bound separately, into the
 * handshake transcript and into every key below. Every key also depends on
 * the handshake exporter of this edge generation, so a capsule never opens
 * in another generation even if pools or control keys were ever kept.
 *
 * A sender encapsulates to each advertised pair as soon as the advert arrives,
 * so takeSend only derives the key and seals. The precomputed shared secrets
 * are wiped when used, on destroy, and if they arrive after destroy. There is
 * at most one per unused advertised pair, so at most seven per edge.
 *
 * Liveness: a sender abandons every reservation whose capsule never left; a
 * receiver ages out candidates that no cell consumes; a starved sender
 * reports the highest identifier it has seen, and the receiver re-sends any
 * advert lost after it. Work an authenticated peer can cause is bounded: one
 * capsule open per identifier, at most a pool's worth pending, and a limit on
 * refills triggered by abandons.
 */
export const NAMED_PREKEY_MECHANISM = "p2party/named-prekeys/v1";

/** Control kinds carried inside FRAME_TYPE_PREKEY_CONTROL. */
export const NAMED_PREKEY_ADVERT = 1;
export const NAMED_PREKEY_ABANDON = 2;
export const NAMED_PREKEY_RECOVERY = 4;
/** A starved sender's report: the highest identifier it has seen. */
export const NAMED_PREKEY_STOCK = 5;
/** AEAD label of a capsule, both in a first cell and in a recovery start. */
const START = 3;

/** Owner's pool sizes: a relayed (TURN) path and a direct path. */
export const NAMED_PREKEY_POOL_RELAY = 2;
export const NAMED_PREKEY_POOL_DIRECT = 7;
export const MAX_NAMED_PREKEY_POOL = NAMED_PREKEY_POOL_DIRECT;

const text = new TextEncoder();
const DOMAIN = text.encode(`${NAMED_PREKEY_MECHANISM}/`);
const AEAD_OVERHEAD = 12 + 16;
const ID_BYTES = 8;
const ROOT_BYTES = 64;
const MAX_ID = (1n << 64n) - 1n;
const REPLAY_WINDOW = 64n;
/** Received-message bindings outlive their cache keys only by accident. */
const MAX_RECEIVED_BINDINGS = 1024;
/** An opened capsule that no cell consumes is released after this. */
const CANDIDATE_TTL_MS = 120_000;
/** A starved sender first reports its stock after this, then backs off. */
const STOCK_REPORT_MS = 2_000;
const MAX_STOCK_REPORT_MS = 30_000;
/** A receiver answers at most one stock report per second. */
const STOCK_ANSWER_MS = 1_000;
/** Refills an abandoning peer can trigger per minute. */
const ABANDON_REFILLS_PER_MINUTE = 2 * 7;

/** The narrow KEM surface this module uses. Tests may wrap real backends. */
export interface NamedPrekeyKem {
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

export interface NamedPrekeyOptions {
  /** ML-KEM-1024 then HQC-5. Production omits this and selects both. */
  readonly kems?: readonly [NamedPrekeyKem, NamedPrekeyKem];
  /** Tests: how long an opened, unconsumed candidate lives. */
  readonly candidateTtlMs?: number;
  /** Tests: how long a starved sender waits before its first report. */
  readonly stockReportMs?: number;
  /** Tests: identifiers this side advertises start after this one. */
  readonly firstPrekeyId?: bigint;
  /** Tests: false encapsulates inside takeSend instead of on arrival. */
  readonly precompute?: boolean;
}

/** The context of one outgoing message, owned by its sender. */
export interface NamedPrekeySend extends PqMessageKeyContext {
  /** Sealed KEM ciphertexts, carried in the first cell's reserved padding. */
  readonly capsule: Uint8Array;
  /** A control packet that reintroduces this capsule without a first cell. */
  readonly recovery: Uint8Array;
  /** Release the peer's pair when this message is cancelled. Idempotent. */
  readonly abandon: () => void;
}

const u64 = (value: bigint): Uint8Array => {
  if (typeof value !== "bigint" || value < 0n || value > MAX_ID)
    throw new RangeError("Invalid named prekey identifier");
  const bytes = new Uint8Array(ID_BYTES);
  new DataView(bytes.buffer).setBigUint64(0, value);
  return bytes;
};
const readId = (bytes: Uint8Array, offset: number): bigint =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(
    offset,
  );
const equal = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, i) => byte === b[i]);
const label = (name: string): Uint8Array => text.encode(name);

/** The KEM ciphertexts and shared secrets for one advertised pair. */
interface Encapsulated {
  readonly results: MlKemEncapsulation[];
  readonly ciphertexts: Uint8Array;
}
const wipeEncapsulated = ({ results }: Encapsulated): void => {
  for (const result of results) result.destroy();
};

interface Candidate {
  readonly root: Uint8Array;
  readonly context: PqMessageKeyContext;
  readonly openedAt: number;
}
interface Slot {
  readonly pairs: MlKemKeyPair[];
  publicKeys: Uint8Array;
  candidate?: Candidate;
}

/**
 * SP 800-227 two-step derivation (RFC 5869, SHA-512). The transcript binds the
 * direction, the prekey identifier, the message's Merkle root, both public
 * keys and both ciphertexts. Sender and receiver pass the same `context`: the
 * sender's outgoing direction label is the receiver's incoming one.
 */
const deriveMessageRoot = async (
  salt: Uint8Array,
  context: Uint8Array,
  publicKeys: Uint8Array,
  ciphertexts: Uint8Array,
  secrets: readonly { readonly sharedSecret: Uint8Array }[],
): Promise<{ rootKey: Uint8Array; binding: Uint8Array }> => {
  const transcript = await sha512(
    concatBytes(
      DOMAIN,
      label("message-root"),
      context,
      publicKeys,
      ciphertexts,
    ),
  );
  const ikm = concatBytes(...secrets.map((secret) => secret.sharedSecret));
  let prk: Uint8Array | undefined;
  try {
    prk = await hkdfSha512Extract(salt, ikm);
    return {
      rootKey: await hkdfSha512Expand(
        prk,
        concatBytes(DOMAIN, label("message-root"), transcript),
        32,
      ),
      binding: transcript.slice(0, 32),
    };
  } finally {
    ikm.fill(0);
    prk?.fill(0);
  }
};

/**
 * Open the prekey pools of one authenticated named edge generation. Only the
 * authenticated handshake supplies the 64-byte exporter.
 */
export async function createNamedPrekeys(
  module: LibCrypto,
  exporter: Uint8Array,
  initiator: boolean,
  policy: ConfirmedMessagePolicy,
  options: NamedPrekeyOptions = {},
) {
  const { roomAnchor, policyDigest, localMember, remoteMember, epoch } = policy;
  if (
    policy.suite !== "mlkem1024-hqc5-v510-v1" ||
    [roomAnchor, policyDigest, localMember, remoteMember, exporter].some(
      (bytes) => bytes.length !== 64,
    ) ||
    equal(localMember, remoteMember)
  )
    throw new Error("Invalid authenticated named prekey policy");
  const suite = text.encode(policy.suite);
  // Unique to this handshake: the scope, the control keys and every message
  // root depend on it.
  const edgeId = await hkdfSha512Expand(
    exporter,
    concatBytes(DOMAIN, label("edge")),
    32,
  );
  const scope = await sha512(
    concatBytes(
      DOMAIN,
      label("scope"),
      edgeId,
      roomAnchor,
      policyDigest,
      u64(epoch),
      initiator ? localMember : remoteMember,
      initiator ? remoteMember : localMember,
      suite,
    ),
  );
  const outgoing = concatBytes(scope, Uint8Array.of(initiator ? 1 : 2));
  const incoming = concatBytes(scope, Uint8Array.of(initiator ? 2 : 1));
  const keys = await hkdfSha512Expand(
    exporter,
    concatBytes(DOMAIN, label("control"), scope),
    64,
  );
  let outKey: CryptoKey;
  let inKey: CryptoKey;
  try {
    const first = await importAes(keys.subarray(0, 32));
    const second = await importAes(keys.subarray(32, 64));
    outKey = initiator ? first : second;
    inKey = initiator ? second : first;
  } finally {
    keys.fill(0);
  }
  // The HKDF-Extract salt of every message root on this edge generation.
  const rootSalt = await hkdfSha512Expand(
    exporter,
    concatBytes(DOMAIN, label("message-root"), scope),
    64,
  );
  const candidateTtlMs = options.candidateTtlMs ?? CANDIDATE_TTL_MS;
  const stockReportMs = options.stockReportMs ?? STOCK_REPORT_MS;
  const precompute = options.precompute ?? true;

  let release = (): void => {};
  let kems: readonly NamedPrekeyKem[];
  if (options.kems) kems = options.kems;
  else {
    const hqc = await acquireMessageHqc(module);
    release = hqc.release;
    kems = [selectMessageMlKem(module), hqc.backend];
  }
  const publicBytes = kems.reduce((n, kem) => n + kem.suite.publicKeyBytes, 0);
  const ciphertextBytes = kems.reduce(
    (n, kem) => n + kem.suite.ciphertextBytes,
    0,
  );
  if (ciphertextBytes + AEAD_OVERHEAD !== NAMED_PREKEY_START_BYTES) {
    release();
    throw new Error("Named prekeys require ML-KEM-1024 and HQC-5");
  }
  const advertItem = ID_BYTES + publicBytes;
  const maxAdvert = 1 + AEAD_OVERHEAD + MAX_NAMED_PREKEY_POOL * advertItem;
  const recoveryBytes = 1 + ID_BYTES + ROOT_BYTES + NAMED_PREKEY_START_BYTES;
  const abandonBytes = 1 + AEAD_OVERHEAD + ID_BYTES;
  const stockBytes = 1 + AEAD_OVERHEAD + ID_BYTES + 8 + 1;

  /** Our advertised pairs that the peer has not consumed or abandoned. */
  const local = new Map<bigint, Slot>();
  /** The peer's advertised public keys this side has not used. */
  const remote = new Map<bigint, Uint8Array>();
  /** Encapsulations to `remote` pairs, started when their advert arrived. */
  const prepared = new Map<bigint, PreparedWork<Encapsulated>>();
  /** Bindings of committed messages while their cached key lives. */
  const received = new Map<
    string,
    { id: bigint; root: Uint8Array; binding: Uint8Array }
  >();
  /** Capsules being opened, so a cell can wait for its own start. */
  const opening = new Map<bigint, Promise<void>>();
  // Capsule opens and abandons change `local`; adverts change only `remote`,
  // so they never queue behind an HQC decapsulation.
  const receiveMutex = new AsyncMutex();
  const advertMutex = new AsyncMutex();
  const closedController = new AbortController();
  let wake = Promise.withResolvers<void>();
  let lastId = options.firstPrekeyId ?? 0n;
  let highestAdvert = 0n;
  let advertWindow = 0n;
  let refill: Promise<void> | undefined;
  let transmit: ((wire: Uint8Array) => void) | undefined;
  let poolTarget: () => number = () => NAMED_PREKEY_POOL_RELAY;
  let sweepTimer: ReturnType<typeof setTimeout> | undefined;
  let stockTimer: ReturnType<typeof setTimeout> | undefined;
  let stockDelay = stockReportMs;
  let starving = 0;
  let lastStockAnswer = -Infinity;
  const abandonRefills: number[] = [];

  const closed = (): boolean => closedController.signal.aborted;
  const requireOpen = (): void => {
    if (closed())
      throw new Error("Named prekeys closed; authenticate the pair again");
  };
  const notify = (): void => {
    wake.resolve();
    wake = Promise.withResolvers<void>();
  };
  const wipeSlot = (slot: Slot): void => {
    for (const pair of slot.pairs) pair.destroy();
    slot.candidate?.context.rootKey.fill(0);
    slot.candidate = undefined;
  };
  const send = (wire: Uint8Array): void => {
    requireOpen();
    if (!transmit) throw new Error("Named prekey transport not started");
    transmit(wire);
  };
  const encapsulate = async (publicKeys: Uint8Array): Promise<Encapsulated> => {
    const results: MlKemEncapsulation[] = [];
    try {
      let offset = 0;
      for (const kem of kems) {
        const end = offset + kem.suite.publicKeyBytes;
        results.push(await kem.encapsulate(publicKeys.subarray(offset, end)));
        offset = end;
      }
      return {
        results,
        ciphertexts: concatBytes(...results.map((result) => result.ciphertext)),
      };
    } catch (error) {
      for (const result of results) result.destroy();
      throw error;
    }
  };
  const sealControl = async (kind: number, body: Uint8Array) => {
    const kindByte = Uint8Array.of(kind);
    const sealed = await aesSeal(outKey, concatBytes(outgoing, kindByte), body);
    return concatBytes(kindByte, sealed);
  };

  // One advert carries every pair of a refill. Refill when the unconsumed
  // pool is at or below half of the current target.
  async function fill(): Promise<void> {
    if (!transmit || closed()) return;
    if (refill) return refill;
    const target = Math.min(
      MAX_NAMED_PREKEY_POOL,
      Math.max(1, Math.trunc(poolTarget())),
    );
    if (local.size > Math.floor(target / 2)) return;
    const count = target - local.size;
    if (count <= 0) return;
    refill = (async () => {
      const fresh: Array<[bigint, Slot]> = [];
      try {
        for (let i = 0; i < count; i++) {
          const slot: Slot = { pairs: [], publicKeys: new Uint8Array(0) };
          fresh.push([++lastId, slot]);
          for (const kem of kems) {
            requireOpen();
            slot.pairs.push(await kem.generateKeyPair());
          }
          slot.publicKeys = concatBytes(
            ...slot.pairs.map((pair) => pair.publicKey),
          );
        }
        const advert = await sealControl(
          NAMED_PREKEY_ADVERT,
          concatBytes(
            ...fresh.map(([id, slot]) => concatBytes(u64(id), slot.publicKeys)),
          ),
        );
        requireOpen();
        // Install before sending: the peer may answer with a first cell
        // before this function regains control.
        for (const [id, slot] of fresh) local.set(id, slot);
        send(advert);
      } catch (error) {
        for (const [id, slot] of fresh) {
          if (local.get(id) === slot) local.delete(id);
          wipeSlot(slot);
        }
        throw error;
      }
    })();
    try {
      await refill;
    } finally {
      refill = undefined;
    }
    // Messages committed during generation can leave the pool low again.
    await fill();
  }
  const scheduleFill = (): void => {
    void fill().catch(() => {
      /* A closed transport retires the edge; a new one authenticates again. */
    });
  };

  // A capsule whose cells never come (a lost message, a sender that went
  // away) would hold its slot forever and stall a small pool.
  const armSweep = (): void => {
    if (sweepTimer !== undefined || closed()) return;
    let next = Infinity;
    for (const slot of local.values())
      if (slot.candidate)
        next = Math.min(next, slot.candidate.openedAt + candidateTtlMs);
    if (next === Infinity) return;
    sweepTimer = setTimeout(
      () => {
        sweepTimer = undefined;
        if (closed()) return;
        const now = performance.now();
        let aged = false;
        for (const [id, slot] of local)
          if (
            slot.candidate &&
            now - slot.candidate.openedAt >= candidateTtlMs
          ) {
            local.delete(id);
            wipeSlot(slot);
            aged = true;
          }
        if (aged) scheduleFill();
        armSweep();
      },
      Math.max(0, next - performance.now()),
    );
  };

  // A sender with an empty pool tells the receiver how far it got, so a lost
  // advert is sent again. Reports back off up to MAX_STOCK_REPORT_MS.
  const armStockReport = (): void => {
    if (stockTimer !== undefined || closed()) return;
    stockTimer = setTimeout(() => {
      stockTimer = undefined;
      if (closed() || starving === 0 || remote.size > 0) return;
      void sealControl(
        NAMED_PREKEY_STOCK,
        concatBytes(
          u64(highestAdvert),
          u64(advertWindow),
          Uint8Array.of(remote.size),
        ),
      )
        .then(send)
        .catch(() => {
          /* The next report or a new generation retries. */
        });
      stockDelay = Math.min(stockDelay * 2, MAX_STOCK_REPORT_MS);
      armStockReport();
    }, stockDelay);
  };

  const advertSeen = (id: bigint): boolean =>
    id <= highestAdvert &&
    (highestAdvert - id >= REPLAY_WINDOW ||
      ((advertWindow >> (highestAdvert - id)) & 1n) === 1n);
  const markAdvert = (id: bigint): void => {
    if (id > highestAdvert) {
      const shift = id - highestAdvert;
      advertWindow =
        shift >= REPLAY_WINDOW ? 0n : BigInt.asUintN(64, advertWindow << shift);
      highestAdvert = id;
    }
    advertWindow |= 1n << (highestAdvert - id);
  };

  // The capsule authenticates before any KEM work. The candidate is
  // disposable until a data cell authenticates and verifies under it.
  async function openStart(id: bigint, root: Uint8Array, capsule: Uint8Array) {
    if (closed()) return;
    const slot = local.get(id);
    // The first capsule that opens for an identifier wins.
    if (!slot || slot.candidate) return;
    const context = concatBytes(incoming, Uint8Array.of(START), u64(id), root);
    const ciphertexts = await aesOpen(inKey, context, capsule);
    const results: MlKemDecapsulation[] = [];
    let material: { rootKey: Uint8Array; binding: Uint8Array } | undefined;
    try {
      if (ciphertexts.length !== ciphertextBytes || closed()) return;
      let offset = 0;
      for (const [index, kem] of kems.entries()) {
        const end = offset + kem.suite.ciphertextBytes;
        results.push(
          await kem.decapsulate(
            ciphertexts.subarray(offset, end),
            slot.pairs[index].secretKey,
          ),
        );
        offset = end;
      }
      material = await deriveMessageRoot(
        rootSalt,
        context,
        slot.publicKeys,
        ciphertexts,
        results,
      );
      if (closed() || local.get(id) !== slot || slot.candidate) return;
      slot.candidate = {
        openedAt: performance.now(),
        root: root.slice(),
        context: {
          rootKey: material.rootKey,
          binding: material.binding,
          epoch: id,
          rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
          firstUse: true,
        },
      };
      material = undefined;
      armSweep();
    } finally {
      for (const result of results) result.destroy();
      material?.rootKey.fill(0);
    }
  }

  const prepareStart = (
    id: bigint,
    root: Uint8Array,
    capsule: Uint8Array,
  ): Promise<void> => {
    if (
      closed() ||
      id === 0n ||
      root.length !== ROOT_BYTES ||
      capsule.length !== NAMED_PREKEY_START_BYTES
    )
      return Promise.resolve();
    const slot = local.get(id);
    // One open per identifier, the first that succeeds wins, and no more
    // pending opens than a pool holds: a peer cannot buy unlimited
    // decapsulations with capsules.
    if (!slot || slot.candidate) return Promise.resolve();
    const pending = opening.get(id);
    if (pending) return pending;
    if (opening.size >= MAX_NAMED_PREKEY_POOL) return Promise.resolve();
    const ownedRoot = root.slice();
    const ownedCapsule = capsule.slice();
    // Registered synchronously, so a cell handled after this control in the
    // same ordered lane waits for its own start instead of being dropped.
    const task = receiveMutex
      .runExclusive(() => openStart(id, ownedRoot, ownedCapsule))
      .catch(() => {
        /* A forged or stale capsule leaves the slot untouched. */
      });
    opening.set(id, task);
    void task.finally(() => {
      if (opening.get(id) === task) opening.delete(id);
    });
    return task;
  };

  return {
    /** Aborted when the edge generation is destroyed. */
    signal: closedController.signal,

    /** Begin advertising. `target` is consulted on every refill. */
    async start(
      transport: (wire: Uint8Array) => void,
      target: () => number = () => NAMED_PREKEY_POOL_RELAY,
    ): Promise<void> {
      requireOpen();
      transmit = transport;
      poolTarget = target;
      await fill();
    },

    /** Re-evaluate the pool target, for example after a path change. */
    retarget(): void {
      scheduleFill();
    },

    /** Send an already-built control packet on this generation's transport. */
    transmit(wire: Uint8Array): void {
      send(wire);
    },

    /** Handle one authenticated-transport control packet from the peer. */
    async accept(wire: Uint8Array): Promise<void> {
      if (closed() || wire.length < 1) return;
      const kind = wire[0];
      if (kind === NAMED_PREKEY_RECOVERY) {
        if (wire.length !== recoveryBytes) return;
        const id = readId(wire, 1);
        const root = wire.subarray(1 + ID_BYTES, 1 + ID_BYTES + ROOT_BYTES);
        return prepareStart(id, root, wire.subarray(1 + ID_BYTES + ROOT_BYTES));
      }
      if (kind === NAMED_PREKEY_ABANDON) {
        if (wire.length !== abandonBytes) return;
      } else if (kind === NAMED_PREKEY_STOCK) {
        if (wire.length !== stockBytes) return;
      } else if (kind === NAMED_PREKEY_ADVERT) {
        if (
          wire.length < 1 + AEAD_OVERHEAD + advertItem ||
          wire.length > maxAdvert
        )
          return;
      } else return;
      const packet = wire.slice(1);
      const mutex = kind === NAMED_PREKEY_ADVERT ? advertMutex : receiveMutex;
      await mutex.runExclusive(async () => {
        requireOpen();
        const body = await aesOpen(
          inKey,
          concatBytes(incoming, Uint8Array.of(kind)),
          packet,
        );
        requireOpen();
        if (kind === NAMED_PREKEY_ABANDON) {
          // An identifier already committed or unknown is ignored.
          const id = readId(body, 0);
          const slot = local.get(id);
          if (slot) {
            local.delete(id);
            wipeSlot(slot);
            const now = performance.now();
            while (abandonRefills.length && now - abandonRefills[0] >= 60_000)
              abandonRefills.shift();
            if (abandonRefills.length < ABANDON_REFILLS_PER_MINUTE) {
              abandonRefills.push(now);
              scheduleFill();
            }
          }
          return;
        }
        if (kind === NAMED_PREKEY_STOCK) {
          const now = performance.now();
          if (now - lastStockAnswer < STOCK_ANSWER_MS) return;
          lastStockAnswer = now;
          // Unopened pairs the peer never saw (its highest identifier and replay
          // window say which) were in an advert that never arrived: send
          // exactly those again.
          const highest = readId(body, 0);
          const seenWindow = readId(body, 8);
          const seenByPeer = (id: bigint): boolean =>
            id <= highest &&
            (highest - id >= REPLAY_WINDOW ||
              ((seenWindow >> (highest - id)) & 1n) === 1n);
          const lost = [...local].filter(
            ([id, slot]) => !seenByPeer(id) && !slot.candidate,
          );
          if (lost.length) {
            send(
              await sealControl(
                NAMED_PREKEY_ADVERT,
                concatBytes(
                  ...lost.map(([id, slot]) =>
                    concatBytes(u64(id), slot.publicKeys),
                  ),
                ),
              ),
            );
          } else scheduleFill();
          return;
        }
        if (body.length % advertItem !== 0)
          throw new Error("Invalid named prekey advertisement");
        const fresh: Array<[bigint, Uint8Array]> = [];
        for (let offset = 0; offset < body.length; offset += advertItem) {
          const id = readId(body, offset);
          if (id === 0n) throw new Error("Invalid named prekey identifier");
          if (advertSeen(id) || fresh.some(([seen]) => seen === id)) continue;
          fresh.push([id, body.slice(offset + ID_BYTES, offset + advertItem)]);
        }
        // An honest peer never has more unconsumed pairs than this bound.
        if (remote.size + fresh.length > MAX_NAMED_PREKEY_POOL)
          throw new Error("Too many named prekeys");
        for (const [id, publicKeys] of fresh) {
          markAdvert(id);
          remote.set(id, publicKeys);
          if (precompute)
            prepared.set(
              id,
              prepareWork(() => encapsulate(publicKeys), wipeEncapsulated),
            );
        }
        if (fresh.length) {
          stockDelay = stockReportMs;
          notify();
        }
      });
    },

    /**
     * Reserve one advertised pair of the peer for a message with this staged
     * Merkle root. Waits only while the pool is empty.
     */
    async takeSend(
      signal: AbortSignal | undefined,
      root: Uint8Array,
    ): Promise<NamedPrekeySend> {
      if (!(root instanceof Uint8Array) || root.length !== ROOT_BYTES)
        throw new Error("A named message requires its staged Merkle root");
      const ownedRoot = root.slice();
      for (;;) {
        requireOpen();
        signal?.throwIfAborted();
        const next = remote.entries().next();
        if (next.done) {
          starving++;
          armStockReport();
          try {
            await waitWithTransferAbort(wake.promise, signal);
          } finally {
            if (--starving === 0) {
              clearTimeout(stockTimer);
              stockTimer = undefined;
            }
          }
          continue;
        }
        const [id, publicKeys] = next.value;
        remote.delete(id);
        const ready = prepared.get(id);
        prepared.delete(id);
        let abandoned = false;
        const abandon = (): void => {
          if (abandoned || closed()) return;
          abandoned = true;
          void sealControl(NAMED_PREKEY_ABANDON, u64(id))
            .then(send)
            .catch(() => {
              /* The peer's pair dies with this generation. */
            });
        };
        let encapsulated: Encapsulated | null = null;
        let material: { rootKey: Uint8Array; binding: Uint8Array } | undefined;
        try {
          // Taken synchronously above, so no other send can use it.
          encapsulated =
            (await ready?.take()) ?? (await encapsulate(publicKeys));
          const context = concatBytes(
            outgoing,
            Uint8Array.of(START),
            u64(id),
            ownedRoot,
          );
          const { results, ciphertexts } = encapsulated;
          material = await deriveMessageRoot(
            rootSalt,
            context,
            publicKeys,
            ciphertexts,
            results,
          );
          const capsule = await aesSeal(outKey, context, ciphertexts);
          requireOpen();
          signal?.throwIfAborted();
          const reserved: NamedPrekeySend = {
            rootKey: material.rootKey,
            binding: material.binding,
            epoch: id,
            rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
            capsule,
            recovery: concatBytes(
              Uint8Array.of(NAMED_PREKEY_RECOVERY),
              u64(id),
              ownedRoot,
              capsule,
            ),
            abandon,
          };
          material = undefined;
          return reserved;
        } catch (error) {
          abandon();
          throw error;
        } finally {
          if (encapsulated) wipeEncapsulated(encapsulated);
          material?.rootKey.fill(0);
        }
      }
    },

    /** Open the capsule of a first cell before that cell is decrypted. */
    prepareStart,

    /** Wait for any capsule of this identifier that is still being opened. */
    settle(id: bigint): Promise<void> {
      return opening.get(id) ?? Promise.resolve();
    },

    /**
     * Resolve the key context of one received cell. A cached message key
     * resolves only for the exact message that committed it. A fresh one
     * resolves only to the candidate opened for this Merkle root.
     */
    resolve(
      id: bigint,
      cacheKey: string,
      root: Uint8Array,
      cached: boolean,
    ): PqMessageKeyContext | null {
      if (closed()) return null;
      const used = received.get(cacheKey);
      // A cached message reuses its stored key: this sentinel only admits
      // that cache hit and can never be combined into a new key.
      if (used)
        return cached && used.id === id && equal(used.root, root)
          ? {
              epoch: id,
              rootKey: new Uint8Array(32),
              binding: used.binding,
              rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
              cachedOnly: true,
            }
          : null;
      if (cached) return null;
      const candidate = local.get(id)?.candidate;
      return candidate && equal(candidate.root, root)
        ? candidate.context
        : null;
    },

    /**
     * Consume the pair after a cell authenticated and verified. Runs inside
     * the ratchet commit, so it never throws: a pair the peer abandoned in the
     * meantime simply leaves nothing to record.
     */
    commit(id: bigint, cacheKey: string, root: Uint8Array): void {
      const slot = local.get(id);
      const candidate = slot?.candidate;
      if (!slot || !candidate || !equal(candidate.root, root)) return;
      received.set(cacheKey, {
        id,
        root: root.slice(),
        binding: candidate.context.binding.slice(),
      });
      while (received.size > MAX_RECEIVED_BINDINGS) {
        const oldest = received.keys().next().value;
        if (oldest === undefined) break;
        received.delete(oldest);
      }
      local.delete(id);
      wipeSlot(slot);
      scheduleFill();
    },

    forget(cacheKey: string): void {
      received.delete(cacheKey);
    },

    /** Counts for tests and diagnostics; never secret. */
    get pool(): { local: number; remote: number } {
      return { local: local.size, remote: remote.size };
    },

    destroy(): void {
      if (closed()) return;
      closedController.abort(new Error("Named prekeys closed"));
      transmit = undefined;
      clearTimeout(sweepTimer);
      clearTimeout(stockTimer);
      sweepTimer = stockTimer = undefined;
      rootSalt.fill(0);
      edgeId.fill(0);
      release();
      for (const slot of local.values()) wipeSlot(slot);
      for (const work of prepared.values()) work.cancel();
      local.clear();
      remote.clear();
      prepared.clear();
      received.clear();
      opening.clear();
      notify();
    },
  };
}

export type NamedPrekeys = Awaited<ReturnType<typeof createNamedPrekeys>>;
