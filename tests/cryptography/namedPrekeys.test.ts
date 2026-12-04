import { afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import {
  createNamedPrekeys,
  NAMED_PREKEY_ADVERT,
  NAMED_PREKEY_POOL_DIRECT,
  NAMED_PREKEY_POOL_RELAY,
  NAMED_PREKEY_ABANDON,
  NAMED_PREKEY_STOCK,
  type NamedPrekeyKem,
  type NamedPrekeyOptions,
  type NamedPrekeys,
} from "../../src/cryptography/namedPrekeys";
import { selectMessageMlKem } from "../../src/cryptography/nativeMessageMlKem";
import {
  createHqc5Backend,
  createMlKemBackend,
  makeDecapsulation,
  makeEncapsulation,
  makeKeyPair,
  ML_KEM_1024_SUITE,
} from "../../src/cryptography/mlkem";
import { concatBytes, sha512 } from "../../src/cryptography/webCryptoSha512";
import { encodePrekeyControlFrame } from "../../src/handlers/prekeyControlFrame";
import {
  NAMED_PREKEY_START_BYTES,
  WIRE_CHUNK_FRAME_LEN,
} from "../../src/utils/constants";

import type { ConfirmedMessagePolicy } from "../../src/cryptography/confirmedMessageChannel";
import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type {
  MlKemEncapsulation,
  MlKemKeyPair,
} from "../../src/cryptography/mlkem";

let module: LibCrypto;
beforeAll(async () => {
  module = await loadTestModule();
});

const digest = (byte: number): Uint8Array => new Uint8Array(64).fill(byte);
const policy = (initiator: boolean): ConfirmedMessagePolicy => ({
  roomAnchor: digest(1),
  epoch: 3n,
  policyDigest: digest(31),
  localMember: digest(initiator ? 41 : 42),
  remoteMember: digest(initiator ? 42 : 41),
  suite: "mlkem1024-hqc5-v510-v1",
});
const rootFor = (index: number): Uint8Array => {
  const root = new Uint8Array(64);
  new DataView(root.buffer).setUint32(0, index + 1);
  root[63] = 0x5a;
  return root;
};
const until = async (condition: () => boolean, ms = 10_000): Promise<void> => {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition timed out");
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
};

/** Real ML-KEM-1024 and HQC-5 backends that remember every pair and decapsulation. */
const recordingKems = () => {
  const pairs: MlKemKeyPair[] = [];
  const decapsulations: Array<{
    kem: number;
    ciphertext: Uint8Array;
    sharedSecret: Uint8Array;
  }> = [];
  const real = [selectMessageMlKem(module), createHqc5Backend(module)];
  const wrap = (kem: (typeof real)[number], index: number): NamedPrekeyKem => ({
    suite: kem.suite,
    async generateKeyPair() {
      const pair = await kem.generateKeyPair();
      pairs.push(pair);
      return pair;
    },
    encapsulate: (publicKey) => kem.encapsulate(publicKey),
    async decapsulate(ciphertext, secretKey) {
      const result = await kem.decapsulate(ciphertext, secretKey);
      decapsulations.push({
        kem: index,
        ciphertext: ciphertext.slice(),
        sharedSecret: result.sharedSecret.slice(),
      });
      return result;
    },
  });
  return {
    real,
    pairs,
    decapsulations,
    kems: [wrap(real[0], 0), wrap(real[1], 1)] as [
      NamedPrekeyKem,
      NamedPrekeyKem,
    ],
  };
};

/**
 * HQC-5 v5.1.0 sizes without its cost: a timing stand-in for protocol tests.
 * Under Bun the real WASM HQC-5 takes about 1.7 ms per key pair, 3.3 ms per
 * encapsulation and 7.2 ms per decapsulation, all on the test's one thread,
 * which would measure this machine's CPU rather than the pool. The real
 * algorithm runs in every other test here.
 */
const standInHqc = (): NamedPrekeyKem => {
  const suite = createHqc5Backend(module).suite;
  const publicBySecret = new Map<string, Uint8Array>();
  const shared = async (publicKey: Uint8Array, ciphertext: Uint8Array) =>
    (await sha512(concatBytes(publicKey, ciphertext))).slice(0, 32);
  return {
    suite,
    async generateKeyPair() {
      const publicKey = crypto.getRandomValues(
        new Uint8Array(suite.publicKeyBytes),
      );
      const secretKey = crypto.getRandomValues(new Uint8Array(32));
      publicBySecret.set(secretKey.join(), publicKey);
      return makeKeyPair(publicKey, secretKey);
    },
    async encapsulate(publicKey) {
      const ciphertext = new Uint8Array(suite.ciphertextBytes);
      for (let i = 0; i < ciphertext.length; i += 65536)
        crypto.getRandomValues(ciphertext.subarray(i, i + 65536));
      return makeEncapsulation(ciphertext, await shared(publicKey, ciphertext));
    },
    async decapsulate(ciphertext, secretKey) {
      const publicKey = publicBySecret.get(secretKey.join());
      return makeDecapsulation(
        publicKey
          ? await shared(publicKey, ciphertext)
          : new Uint8Array(32).fill(0xee),
      );
    },
  };
};

interface LinkOptions {
  readonly kemsA?: [NamedPrekeyKem, NamedPrekeyKem];
  readonly kemsB?: [NamedPrekeyKem, NamedPrekeyKem];
  /** One-way delay of every control packet, in milliseconds. */
  readonly delayMs?: number;
  /** Further options for each side. */
  readonly optionsA?: NamedPrekeyOptions;
  readonly optionsB?: NamedPrekeyOptions;
  /** Return false to lose a packet B sends to A. */
  readonly deliverToA?: (packet: Uint8Array) => boolean;
}

interface Link {
  a: NamedPrekeys;
  b: NamedPrekeys;
  /** Wire frames A→B and B→A, in immediate-mode framing. */
  aToB: Uint8Array[];
  bToA: Uint8Array[];
  /** Adverts A has accepted from B, and when each arrived. */
  advertsAtA: () => number;
  advertArrivals: number[];
  idle: () => Promise<void>;
}

const opened: NamedPrekeys[] = [];
afterEach(() => {
  for (const pool of opened.splice(0)) pool.destroy();
});

/**
 * A (initiator) and B (responder) over an in-order link. `targetB` sizes the
 * pool B advertises, which A spends on messages to B.
 */
const link = async (
  targetA: () => number,
  targetB: () => number,
  options: LinkOptions = {},
): Promise<Link> => {
  const exporter = digest(8);
  const a = await createNamedPrekeys(module, exporter, true, policy(true), {
    ...options.optionsA,
    ...(options.kemsA && { kems: options.kemsA }),
  });
  const b = await createNamedPrekeys(module, exporter, false, policy(false), {
    ...options.optionsB,
    ...(options.kemsB && { kems: options.kemsB }),
  });
  opened.push(a, b);
  const aToB: Uint8Array[] = [];
  const bToA: Uint8Array[] = [];
  let pending: Promise<unknown> = Promise.resolve();
  let adverts = 0;
  const advertArrivals: number[] = [];
  const carry = (
    to: NamedPrekeys,
    log: Uint8Array[],
    packet: Uint8Array,
    countAdvert: boolean,
  ) => {
    log.push(encodePrekeyControlFrame(packet, false));
    if (countAdvert && options.deliverToA && !options.deliverToA(packet))
      return;
    // In order, each packet after its own one-way delay.
    const arrival = new Promise((resolve) =>
      setTimeout(resolve, options.delayMs ?? 0),
    );
    pending = Promise.all([pending, arrival])
      .then(() => to.accept(packet))
      .then(() => {
        if (countAdvert && packet[0] === NAMED_PREKEY_ADVERT) {
          adverts++;
          advertArrivals.push(performance.now());
        }
      });
  };
  await Promise.all([
    a.start((packet) => carry(b, aToB, packet, false), targetA),
    b.start((packet) => carry(a, bToA, packet, true), targetB),
  ]);
  const idle = async (): Promise<void> => {
    for (;;) {
      const seen = pending;
      await seen;
      await new Promise((resolve) => setTimeout(resolve, 5));
      if (seen === pending) return;
    }
  };
  await idle();
  return {
    a,
    b,
    aToB,
    bToA,
    advertsAtA: () => adverts,
    advertArrivals,
    idle,
  };
};

/** The receiver's side of one message's first cell, as ratchetPersist runs it. */
const receive = async (
  receiver: NamedPrekeys,
  epoch: bigint,
  root: Uint8Array,
  capsule: Uint8Array,
  cacheKey: string,
) => {
  await receiver.prepareStart(epoch, root, capsule);
  const context = receiver.resolve(epoch, cacheKey, root, false);
  if (!context) return null;
  // The decrypt combines the root before the commit erases the candidate.
  const used: { rootKey: Uint8Array; binding: Uint8Array; firstUse?: true } = {
    rootKey: context.rootKey.slice(),
    binding: context.binding.slice(),
    firstUse: context.firstUse,
  };
  receiver.commit(epoch, cacheKey, root);
  return used;
};

describe("named per-message prekeys", () => {
  test("pool targets: 2 on a relayed path, 7 on a direct one, retargeted when the path changes", async () => {
    let target = NAMED_PREKEY_POOL_RELAY;
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => target,
    );
    expect(edge.b.pool.local).toBe(2);
    expect(edge.a.pool.remote).toBe(2);
    expect(edge.a.pool.local).toBe(7);
    expect(edge.b.pool.remote).toBe(7);

    // The path became direct: the next refill raises the pool to seven.
    target = NAMED_PREKEY_POOL_DIRECT;
    edge.b.retarget();
    await until(() => edge.a.pool.remote === 7);
    await edge.idle();
    expect(edge.b.pool.local).toBe(7);

    // Back to a relay: no new pairs until the pool falls to half of two.
    target = NAMED_PREKEY_POOL_RELAY;
    edge.b.retarget();
    await edge.idle();
    expect(edge.a.pool.remote).toBe(7);
    for (let i = 0; i < 5; i++) {
      const sent = await edge.a.takeSend(undefined, rootFor(i));
      expect(
        await receive(edge.b, sent.epoch, rootFor(i), sent.capsule, `k${i}`),
      ).not.toBeNull();
    }
    await edge.idle();
    expect(edge.b.pool.local).toBe(2);
    expect(edge.a.pool.remote).toBe(2);
    const adverts = edge.bToA.length;
    const last = await edge.a.takeSend(undefined, rootFor(5));
    await receive(edge.b, last.epoch, rootFor(5), last.capsule, "k5");
    await until(() => edge.a.pool.remote === 2);
    await edge.idle();
    expect(edge.b.pool.local).toBe(2);
    expect(edge.bToA.length).toBe(adverts + 1);
  }, 60_000);

  // Owner's sizes on their paths: a relayed path with a 25 ms one-way delay,
  // a direct one with 10 ms. Twenty sends 50 ms apart, within one second.
  for (const [target, delayMs] of [
    [NAMED_PREKEY_POOL_RELAY, 25],
    [NAMED_PREKEY_POOL_DIRECT, 10],
  ] as const)
    test(`twenty messages sent within one second all deliver and none waits longer than one pool refill (pool ${String(target)})`, async () => {
      // Encapsulations to advertised pairs are precomputed, so a send is ready
      // once it holds a prekey; waiting senders are served in the order they
      // asked.
      const hqc = standInHqc();
      const mlKem = selectMessageMlKem(module);
      const edge = await link(
        () => target,
        () => target,
        { kemsA: [mlKem, hqc], kemsB: [mlKem, hqc], delayMs },
      );
      const commits: number[] = [];
      const requests: number[] = [];
      const served: number[] = [];
      const started = performance.now();
      const results = await Promise.all(
        Array.from({ length: 20 }, async (_, index) => {
          await new Promise((resolve) => setTimeout(resolve, index * 50));
          requests[index] = performance.now();
          const sent = await edge.a.takeSend(undefined, rootFor(index));
          served[index] = performance.now();
          // The first cell crosses the link before the receiver commits.
          await new Promise((resolve) => setTimeout(resolve, delayMs));
          const context = await receive(
            edge.b,
            sent.epoch,
            rootFor(index),
            sent.capsule,
            `message-${String(index)}`,
          );
          commits.push(performance.now());
          expect(context?.rootKey).toEqual(sent.rootKey);
          expect(context?.binding).toEqual(sent.binding);
          return sent;
        }),
      );
      const requestedWithin = requests.at(-1)! - started;
      expect(requestedWithin).toBeLessThan(1000);
      expect(new Set(results.map((sent) => sent.epoch)).size).toBe(20);
      expect(new Set(results.map((sent) => sent.rootKey.join())).size).toBe(20);
      // One refill: from a commit to the arrival of the advert it triggers.
      const refills = edge.advertArrivals.slice(1).map((arrival) => {
        const trigger = commits.filter((commit) => commit <= arrival).at(-1);
        return trigger === undefined ? 0 : arrival - trigger;
      });
      const oneRefill = Math.max(...refills, 0);
      const waits = requests.map((asked, k) => served[k] - asked);
      for (const wait of waits) expect(wait).toBeLessThanOrEqual(oneRefill + 5);
      console.log(
        `pool ${String(target)}, one-way ${String(delayMs)} ms: 20 sends in ${requestedWithin.toFixed(0)} ms; ` +
          `longest wait ${Math.max(...waits).toFixed(1)} ms; longest refill ${oneRefill.toFixed(1)} ms; ` +
          `${String(edge.advertArrivals.length - 1)} refills`,
      );
    }, 60_000);

  test("twenty messages with the real HQC-5 all deliver, each under its own fresh prekey", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    const started = performance.now();
    const results = await Promise.all(
      Array.from({ length: 20 }, async (_, index) => {
        await new Promise((resolve) => setTimeout(resolve, index * 50));
        const sent = await edge.a.takeSend(undefined, rootFor(index));
        const context = await receive(
          edge.b,
          sent.epoch,
          rootFor(index),
          sent.capsule,
          `real-${String(index)}`,
        );
        expect(context?.rootKey).toEqual(sent.rootKey);
        return sent.epoch;
      }),
    );
    expect(new Set(results).size).toBe(20);
    console.log(
      `real HQC-5, both peers on one thread: 20 messages delivered in ${(performance.now() - started).toFixed(0)} ms`,
    );
  }, 120_000);

  test("a sender that finds the pool empty is served by the next refill", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_RELAY,
      () => NAMED_PREKEY_POOL_RELAY,
    );
    const first = await edge.a.takeSend(undefined, rootFor(0));
    const second = await edge.a.takeSend(undefined, rootFor(1));
    let served = false;
    const third = edge.a.takeSend(undefined, rootFor(2)).then((sent) => {
      served = true;
      return sent;
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(served).toBe(false);
    const adverts = edge.advertsAtA();
    await receive(edge.b, first.epoch, rootFor(0), first.capsule, "f");
    const sent = await third;
    expect(edge.advertsAtA()).toBe(adverts + 1);
    expect(sent.epoch).toBeGreaterThan(second.epoch);
  }, 60_000);

  test("an unknown, reused, misbound or tampered prekey is rejected without consuming a slot", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    const first = await edge.a.takeSend(undefined, rootFor(1));
    expect(
      await receive(edge.b, first.epoch, rootFor(1), first.capsule, "first"),
    ).not.toBeNull();
    await edge.idle();
    const before = edge.b.pool.local;
    expect(before).toBe(6);

    // Unknown identifier.
    expect(
      await receive(
        edge.b,
        first.epoch + 1000n,
        rootFor(1),
        first.capsule,
        "x",
      ),
    ).toBeNull();
    // Reused identifier, replayed with the original capsule, for a new message.
    expect(
      await receive(edge.b, first.epoch, rootFor(1), first.capsule, "again"),
    ).toBeNull();
    // A replayed recovery start for the consumed identifier.
    await edge.b.accept(first.recovery);
    expect(edge.b.resolve(first.epoch, "again", rootFor(1), false)).toBeNull();
    expect(edge.b.pool.local).toBe(before);

    const second = await edge.a.takeSend(undefined, rootFor(2));
    // The capsule authenticates its message root: a different root fails.
    expect(
      await receive(edge.b, second.epoch, rootFor(3), second.capsule, "bound"),
    ).toBeNull();
    const tampered = second.capsule.slice();
    tampered[100] ^= 1;
    expect(
      await receive(edge.b, second.epoch, rootFor(2), tampered, "tampered"),
    ).toBeNull();
    expect(edge.b.pool.local).toBe(before);
    // A candidate alone consumes nothing.
    await edge.b.prepareStart(second.epoch, rootFor(2), second.capsule);
    expect(
      edge.b.resolve(second.epoch, "second", rootFor(2), false)?.firstUse,
    ).toBe(true);
    expect(edge.b.pool.local).toBe(before);
    // The genuine pair consumes exactly one slot.
    edge.b.commit(second.epoch, "second", rootFor(2));
    expect(edge.b.pool.local).toBe(before - 1);
    // A cached key resolves only for the message that committed it.
    expect(
      edge.b.resolve(second.epoch, "second", rootFor(2), true),
    ).not.toBeNull();
    expect(edge.b.resolve(second.epoch, "other", rootFor(2), true)).toBeNull();
    expect(edge.b.resolve(second.epoch, "second", rootFor(5), true)).toBeNull();
    edge.b.forget("second");
    expect(edge.b.resolve(second.epoch, "second", rootFor(2), true)).toBeNull();
  }, 60_000);

  test("a recovery start opens the same candidate as a first cell, and an abandon releases a reserved pair", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    const sent = await edge.a.takeSend(undefined, rootFor(9));
    expect(sent.capsule.length).toBe(NAMED_PREKEY_START_BYTES);
    expect(sent.recovery.length).toBe(1 + 8 + 64 + NAMED_PREKEY_START_BYTES);
    await edge.b.accept(sent.recovery);
    await edge.b.settle(sent.epoch);
    expect(edge.b.resolve(sent.epoch, "r", rootFor(9), false)?.rootKey).toEqual(
      sent.rootKey,
    );

    const cancelled = await edge.a.takeSend(undefined, rootFor(10));
    const local = edge.b.pool.local;
    cancelled.abandon();
    cancelled.abandon();
    await until(() => edge.b.pool.local < local);
    await edge.idle();
    expect(edge.b.pool.local).toBe(local - 1);

    // An aborted wait reserves nothing.
    const empty = await link(
      () => NAMED_PREKEY_POOL_RELAY,
      () => NAMED_PREKEY_POOL_RELAY,
    );
    await empty.a.takeSend(undefined, rootFor(1));
    await empty.a.takeSend(undefined, rootFor(2));
    expect(empty.a.pool.remote).toBe(0);
    const abort = new AbortController();
    const waiting = empty.a.takeSend(abort.signal, rootFor(3));
    abort.abort(new Error("cancelled by test"));
    await expect(waiting).rejects.toThrow("cancelled by test");
    await expect(
      empty.a.takeSend(undefined, new Uint8Array(32)),
    ).rejects.toThrow("Merkle root");
  }, 60_000);

  test("destroying the edge wipes every pool secret and fails pending senders", async () => {
    const recorded = recordingKems();
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
      { kemsB: recorded.kems },
    );
    expect(recorded.pairs.length).toBe(2 * NAMED_PREKEY_POOL_DIRECT);
    const sent = await edge.a.takeSend(undefined, rootFor(4));
    await edge.b.prepareStart(sent.epoch, rootFor(4), sent.capsule);
    const candidate = edge.b.resolve(sent.epoch, "c", rootFor(4), false)!;
    expect(candidate.rootKey.some(Boolean)).toBe(true);

    edge.b.destroy();
    expect(edge.b.signal.aborted).toBe(true);
    for (const pair of recorded.pairs) {
      expect(pair.destroyed).toBe(true);
      expect(pair.secretKey.some(Boolean)).toBe(false);
    }
    expect(candidate.rootKey.some(Boolean)).toBe(false);
    expect(edge.b.pool).toEqual({ local: 0, remote: 0 });
    expect(edge.b.resolve(sent.epoch, "c", rootFor(4), false)).toBeNull();
    await expect(edge.b.takeSend(undefined, rootFor(5))).rejects.toThrow(
      "closed",
    );

    edge.a.destroy();
    await expect(edge.a.takeSend(undefined, rootFor(6))).rejects.toThrow(
      "closed",
    );
  }, 60_000);

  test("a commit and an abandon each wipe the slot's secrets", async () => {
    const recorded = recordingKems();
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
      { kemsB: recorded.kems },
    );
    // Slot n owns pairs 2n and 2n + 1, in advertising order.
    const slotPairs = (n: number) => recorded.pairs.slice(2 * n, 2 * n + 2);
    const first = await edge.a.takeSend(undefined, rootFor(0));
    const second = await edge.a.takeSend(undefined, rootFor(1));
    for (const pair of [...slotPairs(0), ...slotPairs(1)])
      expect(pair.destroyed).toBe(false);
    await receive(edge.b, first.epoch, rootFor(0), first.capsule, "c");
    for (const pair of slotPairs(0)) {
      expect(pair.destroyed).toBe(true);
      expect(pair.secretKey.some(Boolean)).toBe(false);
    }
    second.abandon();
    await until(() => slotPairs(1).every((pair) => pair.destroyed));
    for (const pair of slotPairs(1))
      expect(pair.secretKey.some(Boolean)).toBe(false);
    expect(slotPairs(2).some((pair) => pair.destroyed)).toBe(false);
  }, 60_000);

  test("a capsule reflected to its sender, or replayed into another edge, opens nothing", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    const sent = await edge.a.takeSend(undefined, rootFor(3));
    // A holds its own slot with the same identifier.
    const localBefore = edge.a.pool.local;
    await edge.a.prepareStart(sent.epoch, rootFor(3), sent.capsule);
    expect(edge.a.resolve(sent.epoch, "r", rootFor(3), false)).toBeNull();
    await edge.a.accept(sent.recovery);
    expect(edge.a.resolve(sent.epoch, "r", rootFor(3), false)).toBeNull();
    expect(edge.a.pool.local).toBe(localBefore);

    // Pools with another exporter, epoch or member pair hold slots with the
    // same identifier and cannot open it either.
    const variants: Array<[Uint8Array, ConfirmedMessagePolicy]> = [
      [digest(9), policy(false)],
      [digest(8), { ...policy(false), epoch: 4n }],
      [digest(8), { ...policy(false), localMember: digest(43) }],
      [digest(8), { ...policy(false), roomAnchor: digest(2) }],
    ];
    for (const [exporter, other] of variants) {
      const stranger = await createNamedPrekeys(module, exporter, false, other);
      opened.push(stranger);
      await stranger.start(
        () => {},
        () => NAMED_PREKEY_POOL_DIRECT,
      );
      expect(stranger.pool.local).toBe(7);
      await stranger.prepareStart(sent.epoch, rootFor(3), sent.capsule);
      expect(stranger.resolve(sent.epoch, "r", rootFor(3), false)).toBeNull();
      expect(stranger.pool.local).toBe(7);
    }
    // The genuine receiver still opens it.
    expect(
      (await receive(edge.b, sent.epoch, rootFor(3), sent.capsule, "r"))
        ?.rootKey,
    ).toEqual(sent.rootKey);
  }, 120_000);

  test("a cached message's context cannot derive a key, and an empty root is refused", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    const sent = await edge.a.takeSend(undefined, rootFor(4));
    await receive(edge.b, sent.epoch, rootFor(4), sent.capsule, "k");
    const cached = edge.b.resolve(sent.epoch, "k", rootFor(4), true)!;
    expect(cached.cachedOnly).toBe(true);
    const { combinePqMessageKey } =
      await import("../../src/cryptography/pqMessageKey");
    const header = { dhPub: new Uint8Array(32).fill(1), N: 0, PN: 0 };
    expect(() =>
      combinePqMessageKey(new Uint8Array(32).fill(2), cached, header, module),
    ).toThrow("empty PQ root");
    expect(() =>
      combinePqMessageKey(
        new Uint8Array(32).fill(2),
        { ...cached, cachedOnly: undefined },
        header,
        module,
      ),
    ).toThrow("empty PQ root");
  }, 60_000);

  test("relayed pool: two leaked reservations age out and the sender continues", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_RELAY,
      () => NAMED_PREKEY_POOL_RELAY,
      { optionsB: { candidateTtlMs: 60 } },
    );
    // Both prekeys reserved; their capsules arrive but no cell ever does.
    const first = await edge.a.takeSend(undefined, rootFor(0));
    const second = await edge.a.takeSend(undefined, rootFor(1));
    await edge.b.accept(first.recovery);
    await edge.b.accept(second.recovery);
    expect(edge.a.pool.remote).toBe(0);
    expect(edge.b.pool.local).toBe(2);
    // Without aging this would wait until the edge re-authenticated.
    const third = await edge.a.takeSend(undefined, rootFor(2));
    expect(third.epoch).toBeGreaterThan(second.epoch);
    expect(
      await receive(edge.b, third.epoch, rootFor(2), third.capsule, "t"),
    ).not.toBeNull();
  }, 60_000);

  test("one capsule open per identifier, and abandon-driven refills are bounded", async () => {
    let decapsulations = 0;
    const recorded = recordingKems();
    const counting: [NamedPrekeyKem, NamedPrekeyKem] = [
      {
        ...recorded.kems[0],
        decapsulate: (ciphertext, secretKey) => {
          decapsulations++;
          return recorded.kems[0].decapsulate(ciphertext, secretKey);
        },
      },
      recorded.kems[1],
    ];
    const edge = await link(
      () => NAMED_PREKEY_POOL_RELAY,
      () => NAMED_PREKEY_POOL_RELAY,
      { kemsB: counting, optionsA: { stockReportMs: 20 } },
    );
    const sent = await edge.a.takeSend(undefined, rootFor(0));
    const other = await edge.a.takeSend(undefined, rootFor(1));
    // The same capsule twice at once, and another capsule for the same
    // identifier afterwards: one decapsulation in all.
    await Promise.all([
      edge.b.prepareStart(sent.epoch, rootFor(0), sent.capsule),
      edge.b.prepareStart(sent.epoch, rootFor(0), sent.capsule),
    ]);
    await edge.b.accept(sent.recovery);
    const foreign = other.capsule;
    await edge.b.prepareStart(sent.epoch, rootFor(0), foreign);
    expect(decapsulations).toBe(1);
    expect(edge.b.resolve(sent.epoch, "s", rootFor(0), false)?.rootKey).toEqual(
      sent.rootKey,
    );

    // Reserve-and-abandon in a loop: refills stop after fourteen a minute,
    // and a stock report still keeps the sender alive.
    other.abandon();
    await edge.idle();
    const advertsBefore = edge.bToA.length;
    const reportsBefore = edge.aToB.filter(
      (frame) => frame[5] === NAMED_PREKEY_STOCK,
    ).length;
    for (let i = 0; i < 17; i++) {
      const reserved = await edge.a.takeSend(undefined, rootFor(10 + i));
      reserved.abandon();
      await edge.idle();
    }
    const adverts = edge.bToA.length - advertsBefore;
    const reports =
      edge.aToB.filter((frame) => frame[5] === NAMED_PREKEY_STOCK).length -
      reportsBefore;
    // Fourteen abandon-driven refills; every further one answered a report,
    // and those are answered at most once a second.
    expect(reports).toBeGreaterThan(0);
    expect(adverts).toBeLessThanOrEqual(14 + reports + 1);
  }, 120_000);

  test("a lost advert is sent again after the starved sender's stock report", async () => {
    let lose = false;
    const edge = await link(
      () => NAMED_PREKEY_POOL_RELAY,
      () => NAMED_PREKEY_POOL_RELAY,
      {
        optionsA: { stockReportMs: 20 },
        deliverToA: (packet) => {
          if (!lose || packet[0] !== NAMED_PREKEY_ADVERT) return true;
          lose = false;
          return false;
        },
      },
    );
    lose = true;
    const first = await edge.a.takeSend(undefined, rootFor(0));
    // The refill this commit triggers is lost on the way.
    await receive(edge.b, first.epoch, rootFor(0), first.capsule, "f");
    await until(() => !lose);
    await edge.idle();
    await edge.a.takeSend(undefined, rootFor(1));
    expect(edge.a.pool.remote).toBe(0);
    const reports = () =>
      edge.aToB.filter((frame) => frame[5] === NAMED_PREKEY_STOCK).length;
    // Starved: the report goes out, and the same identifier comes back.
    const third = await edge.a.takeSend(undefined, rootFor(2));
    expect(reports()).toBeGreaterThan(0);
    expect(
      await receive(edge.b, third.epoch, rootFor(2), third.capsule, "t"),
    ).not.toBeNull();
    expect(edge.aToB.some((frame) => frame[5] === NAMED_PREKEY_ABANDON)).toBe(
      false,
    );
  }, 60_000);

  test("advert bounds: replays are ignored, an oversized pool and an oversized packet are refused", async () => {
    const edge = await link(
      () => NAMED_PREKEY_POOL_DIRECT,
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    const advert = edge.bToA[0].slice(5);
    expect(edge.a.pool.remote).toBe(7);
    // Replaying the advert adds nothing.
    await edge.a.accept(advert);
    expect(edge.a.pool.remote).toBe(7);
    // A short or unknown packet is ignored before any cryptography.
    await edge.a.accept(Uint8Array.of(NAMED_PREKEY_ADVERT));
    await edge.a.accept(Uint8Array.of(77, 1, 2, 3));
    expect(edge.a.pool.remote).toBe(7);
    // A forged advert fails authentication.
    const forged = advert.slice();
    forged[40] ^= 1;
    await expect(edge.a.accept(forged)).rejects.toThrow();
    expect(edge.a.pool.remote).toBe(7);

    // A second responder with the same control keys advertises seven fresh
    // identifiers: fourteen unused would exceed the bound.
    const extra: Uint8Array[] = [];
    const twin = await createNamedPrekeys(
      module,
      digest(8),
      false,
      policy(false),
      { firstPrekeyId: 1000n },
    );
    opened.push(twin);
    await twin.start(
      (packet) => extra.push(packet),
      () => NAMED_PREKEY_POOL_DIRECT,
    );
    expect(extra[0].length).toBe(advert.length);
    await expect(edge.a.accept(extra[0])).rejects.toThrow("Too many");
    expect(edge.a.pool.remote).toBe(7);

    // The largest valid advert is accepted by an empty pool; one byte more
    // is dropped unread.
    const empty = await createNamedPrekeys(
      module,
      digest(8),
      true,
      policy(true),
    );
    opened.push(empty);
    await empty.accept(Uint8Array.of(...extra[0], 0));
    expect(empty.pool.remote).toBe(0);
    await empty.accept(extra[0]);
    expect(empty.pool.remote).toBe(7);
  }, 60_000);
});

describe("bytes on the wire per short message", () => {
  test("adverts amortize to about one public-key set per message; the first cell stays 65,490 bytes", async () => {
    // The stand-in has HQC-5's exact sizes, so the wire bytes are the same.
    const hqc = standInHqc();
    const kems: [NamedPrekeyKem, NamedPrekeyKem] = [
      selectMessageMlKem(module),
      hqc,
    ];
    const measure = async (target: number) => {
      const edge = await link(
        () => target,
        () => target,
        { kemsA: kems, kemsB: kems },
      );
      const initial = edge.bToA.reduce((n, frame) => n + frame.length, 0);
      const messages = 40;
      for (let i = 0; i < messages; i++) {
        const sent = await edge.a.takeSend(undefined, rootFor(i));
        await receive(edge.b, sent.epoch, rootFor(i), sent.capsule, `m${i}`);
        await edge.idle();
      }
      await until(() => edge.a.pool.remote === target);
      await edge.idle();
      const total = edge.bToA.reduce((n, frame) => n + frame.length, 0);
      const steady = (total - initial) / messages;
      return {
        initialAdvertBytes: initial,
        advertBytesPerMessage: steady,
        refills: edge.bToA.length - 1,
        // A short message is one uniform first cell carrying its capsule.
        bytesPerShortMessage: WIRE_CHUNK_FRAME_LEN + steady,
      };
    };
    const relay = await measure(NAMED_PREKEY_POOL_RELAY);
    const direct = await measure(NAMED_PREKEY_POOL_DIRECT);
    // type(1) ‖ length(4) ‖ kind(1) ‖ nonce(12) ‖ n × (id(8) ‖ 8,805) ‖ tag(16)
    const advert = (n: number) => 5 + 1 + 12 + 16 + n * (8 + 1568 + 7237);
    expect(relay.initialAdvertBytes).toBe(advert(2));
    expect(direct.initialAdvertBytes).toBe(advert(7));
    expect(relay.advertBytesPerMessage).toBe(advert(1));
    expect(direct.advertBytesPerMessage).toBe(advert(4) / 4);
    console.log(JSON.stringify({ relay, direct }));
  }, 120_000);
});

/**
 * Real ML-KEM-1024 and HQC-5 made deterministic: key pairs from a counter, and
 * encapsulation coins from the public key, so the order in which a sender
 * encapsulates does not change its output. `gate` holds encapsulations back.
 */
const deterministicKems = (tag: number) => {
  const backends = [
    createMlKemBackend(module, ML_KEM_1024_SUITE),
    createHqc5Backend(module),
  ] as const;
  const encapsulations: MlKemEncapsulation[] = [];
  let counter = 0;
  let gate: Promise<void> | undefined;
  let delayMs = 0;
  const wrap = (
    kem: (typeof backends)[number],
    index: number,
  ): NamedPrekeyKem => ({
    suite: kem.suite,
    async generateKeyPair() {
      const seed = await sha512(Uint8Array.of(tag, index, ++counter));
      return kem.deriveKeyPair(seed.subarray(0, kem.suite.keyPairRandomBytes));
    },
    async encapsulate(publicKey) {
      await gate;
      if (delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs));
      const coins = await sha512(concatBytes(Uint8Array.of(index), publicKey));
      const result = await kem.encapsulateDeterministically(
        publicKey,
        coins.subarray(0, kem.suite.encapsRandomBytes),
      );
      encapsulations.push(result);
      return result;
    },
    decapsulate: (ciphertext, secretKey) =>
      kem.decapsulate(ciphertext, secretKey),
  });
  return {
    kems: [wrap(backends[0], 0), wrap(backends[1], 1)] as [
      NamedPrekeyKem,
      NamedPrekeyKem,
    ],
    encapsulations,
    hold(): () => void {
      const held = Promise.withResolvers<void>();
      gate = held.promise;
      return () => {
        gate = undefined;
        held.resolve();
      };
    },
    slow(ms: number): void {
      delayMs = ms;
    },
  };
};

/** One responder B and senders A that accept B's first advert. */
const senders = async (
  configs: ReadonlyArray<{
    precompute: boolean;
    kems?: [NamedPrekeyKem, NamedPrekeyKem];
  }>,
) => {
  const exporter = digest(8);
  const b = await createNamedPrekeys(module, exporter, false, policy(false), {
    kems: deterministicKems(2).kems,
  });
  opened.push(b);
  const adverts: Uint8Array[] = [];
  await b.start(
    (packet) => adverts.push(packet),
    () => NAMED_PREKEY_POOL_DIRECT,
  );
  const a: NamedPrekeys[] = [];
  for (const { precompute, kems } of configs) {
    const sender = await createNamedPrekeys(
      module,
      exporter,
      true,
      policy(true),
      { precompute, ...(kems && { kems }) },
    );
    opened.push(sender);
    await sender.start(
      () => {},
      () => NAMED_PREKEY_POOL_RELAY,
    );
    await sender.accept(adverts[0]);
    a.push(sender);
  }
  return { b, a };
};

describe("precomputed encapsulations", () => {
  test("precomputed and inline encapsulations put the same bytes on the wire", async () => {
    const early = deterministicKems(1);
    const inline = deterministicKems(1);
    const edge = await senders([
      { precompute: true, kems: early.kems },
      { precompute: false, kems: inline.kems },
    ]);
    // On arrival of the advert: one encapsulation per KEM and pair.
    await until(
      () => early.encapsulations.length === 2 * NAMED_PREKEY_POOL_DIRECT,
    );
    expect(inline.encapsulations.length).toBe(0);

    // Fixed AES-GCM nonces make the two senders' capsules comparable.
    const nonces = spyOn(crypto, "getRandomValues").mockImplementation(
      <T extends ArrayBufferView | null>(array: T): T => {
        if (array)
          new Uint8Array(array.buffer, array.byteOffset, array.byteLength).fill(
            0x5a,
          );
        return array;
      },
    );
    let sent: Awaited<ReturnType<NamedPrekeys["takeSend"]>>[][];
    try {
      sent = [];
      for (const sender of edge.a) {
        const out = [];
        for (let i = 0; i < 3; i++)
          out.push(await sender.takeSend(undefined, rootFor(i)));
        sent.push(out);
      }
    } finally {
      nonces.mockRestore();
    }
    const [precomputed, computed] = sent;
    for (let i = 0; i < 3; i++) {
      expect(precomputed[i].epoch).toBe(computed[i].epoch);
      expect(precomputed[i].capsule).toEqual(computed[i].capsule);
      expect(precomputed[i].recovery).toEqual(computed[i].recovery);
      expect(precomputed[i].rootKey).toEqual(computed[i].rootKey);
      expect(precomputed[i].binding).toEqual(computed[i].binding);
      const context = await receive(
        edge.b,
        precomputed[i].epoch,
        rootFor(i),
        precomputed[i].capsule,
        `wire-${String(i)}`,
      );
      expect(context?.rootKey).toEqual(precomputed[i].rootKey);
    }
    expect(inline.encapsulations.length).toBe(2 * 3);

    // Used shared secrets are wiped; the four unused pairs' wait for a send.
    const wiped = (list: MlKemEncapsulation[]) =>
      list.filter(
        (result) => result.destroyed && !result.sharedSecret.some(Boolean),
      ).length;
    expect(wiped(early.encapsulations)).toBe(2 * 3);
    expect(wiped(inline.encapsulations)).toBe(2 * 3);
    edge.a[0].destroy();
    expect(wiped(early.encapsulations)).toBe(2 * NAMED_PREKEY_POOL_DIRECT);
  }, 60_000);

  test("destroy wipes precomputed secrets, also those that finish afterwards", async () => {
    const kems = deterministicKems(1);
    const release = kems.hold();
    const edge = await senders([{ precompute: true, kems: kems.kems }]);
    // The first ML-KEM encapsulation of every pair is waiting at the gate.
    edge.a[0].destroy();
    release();
    await until(() => kems.encapsulations.length >= NAMED_PREKEY_POOL_DIRECT);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(kems.encapsulations.length).toBeGreaterThan(0);
    for (const result of kems.encapsulations) {
      expect(result.destroyed).toBe(true);
      expect(result.sharedSecret.some(Boolean)).toBe(false);
    }
  }, 60_000);

  test("once precomputed, a send only derives and seals", async () => {
    const early = deterministicKems(1);
    const inline = deterministicKems(1);
    early.slow(150);
    inline.slow(150);
    const edge = await senders([
      { precompute: true, kems: early.kems },
      { precompute: false, kems: inline.kems },
    ]);
    await until(
      () => early.encapsulations.length === 2 * NAMED_PREKEY_POOL_DIRECT,
    );
    const latency = async (sender: NamedPrekeys, index: number) => {
      const started = performance.now();
      await sender.takeSend(undefined, rootFor(index));
      return performance.now() - started;
    };
    expect(await latency(edge.a[0], 0)).toBeLessThan(100);
    expect(await latency(edge.a[1], 0)).toBeGreaterThanOrEqual(2 * 150 - 5);

    // The production backends, real HQC-5 included.
    const real = await senders([{ precompute: true }, { precompute: false }]);
    await new Promise((resolve) => setTimeout(resolve, 500));
    const samples = [[], []] as number[][];
    for (let i = 0; i < NAMED_PREKEY_POOL_DIRECT; i++)
      for (const [k, sender] of real.a.entries())
        samples[k].push(await latency(sender, i));
    const median = (values: number[]) =>
      values.sort((x, y) => x - y)[values.length >> 1];
    console.log(
      `takeSend median with real HQC-5: precomputed ${median(samples[0]).toFixed(2)} ms, ` +
        `inline ${median(samples[1]).toFixed(2)} ms`,
    );
    expect(median(samples[0])).toBeLessThan(median(samples[1]));
  }, 60_000);
});
