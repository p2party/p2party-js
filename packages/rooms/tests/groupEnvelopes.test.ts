import { afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";

import { loadTestModule } from "../../crypto/src/testModule";
import { selectMessageMlKem } from "../../crypto/src/nativeMessageMlKem";
import {
  createHqc5Backend,
  createMlKemBackend,
  ML_KEM_1024_SUITE,
} from "../../crypto/src/mlkem";
import {
  GROUP_ENVELOPE_SUITE,
  GroupEnvelopeUnknownKey,
  openGroupEnvelopes,
  type GroupEnvelopeOptions,
  type GroupEnvelopes,
  type PrekeyKem,
} from "../src/groupEnvelopes";
import * as envelopes from "../src/groupEnvelopes";

import type { LibCrypto } from "../../crypto/src/libcrypto";
import type { MlKemEncapsulation, MlKemKeyPair } from "../../crypto/src/mlkem";

let module: LibCrypto;
beforeAll(async () => {
  module = await loadTestModule();
});

const text = new TextEncoder();
const sha512 = async (bytes: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-512", Uint8Array.from(bytes)));
const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const filled = (byte: number): Uint8Array => new Uint8Array(64).fill(byte);
const messageId = (n: number): Uint8Array => {
  const id = new Uint8Array(64);
  new DataView(id.buffer).setUint32(0, n + 1);
  id[63] = 0x1d;
  return id;
};

// Sizes from the spec's "Wire formats".
const HEADER = 1 + 64 + 64 + 64 + 64 + 16 + 1;
const ENTRY = 8 + 32 + 1568 + 7237;
const CAPSULE = 8 + 32 + 1568 + 14421 + 12 + 32 + 16;

const ANCHOR = filled(0xa1);
const POLICY = filled(0xb2);

interface Member {
  name: string;
  keys: CryptoKeyPair;
  self: Uint8Array;
  env: GroupEnvelopes;
  verify: (message: Uint8Array, signature: Uint8Array) => Promise<boolean>;
}

const created: GroupEnvelopes[] = [];
afterEach(() => {
  for (const env of created.splice(0)) env.destroy();
});

const member = async (
  name: string,
  options: GroupEnvelopeOptions & {
    anchor?: Uint8Array;
    policy?: Uint8Array;
    keys?: CryptoKeyPair;
  } = {},
): Promise<Member> => {
  const keys =
    options.keys ??
    ((await crypto.subtle.generateKey({ name: "Ed25519" }, false, [
      "sign",
      "verify",
    ])) as CryptoKeyPair);
  const self = await sha512(text.encode(`member/${name}`));
  const env = await openGroupEnvelopes(
    module,
    {
      groupAnchor: options.anchor ?? ANCHOR,
      policyDigest: options.policy ?? POLICY,
      self,
      sign: async (message) =>
        new Uint8Array(
          await crypto.subtle.sign(
            "Ed25519",
            keys.privateKey,
            Uint8Array.from(message),
          ),
        ),
    },
    options,
  );
  created.push(env);
  return {
    name,
    keys,
    self,
    env,
    verify: (message, signature) =>
      crypto.subtle.verify(
        "Ed25519",
        keys.publicKey,
        Uint8Array.from(signature),
        Uint8Array.from(message),
      ),
  };
};

/** A copy of `advert` changed by `edit` and signed again by `owner`. */
const resign = async (
  owner: Member,
  advert: Uint8Array,
  edit: (message: Uint8Array) => void,
): Promise<Uint8Array> => {
  const count = advert[HEADER - 1];
  const message = advert.slice(0, HEADER + count * ENTRY);
  edit(message);
  const signature = new Uint8Array(
    await crypto.subtle.sign("Ed25519", owner.keys.privateKey, message),
  );
  const length = new Uint8Array(2);
  new DataView(length.buffer).setUint16(0, signature.length);
  return Uint8Array.of(...message, ...length, ...signature);
};

/** `owner` advertises its prekeys to `holder`, which may then seal to it. */
const stock = async (owner: Member, holder: Member, target: 2 | 7 = 2) => {
  const advert = await owner.env.advertise(holder.self, target);
  if (advert) await holder.env.acceptAdvert(owner.self, advert, owner.verify);
  return advert;
};

/** Real ML-KEM-1024 and HQC-5 that remember their key pairs, with a gate on decapsulation. */
const instrumentedKems = () => {
  const real = [selectMessageMlKem(module), createHqc5Backend(module)];
  const pairs: MlKemKeyPair[] = [];
  let gate: Promise<void> | undefined;
  const wrap = (kem: (typeof real)[number]): PrekeyKem => ({
    suite: kem.suite,
    async generateKeyPair() {
      const pair = await kem.generateKeyPair();
      pairs.push(pair);
      return pair;
    },
    encapsulate: (publicKey) => kem.encapsulate(publicKey),
    async decapsulate(ciphertext, secretKey) {
      await gate;
      return kem.decapsulate(ciphertext, secretKey);
    },
  });
  return {
    pairs,
    hold(): () => void {
      const held = Promise.withResolvers<void>();
      gate = held.promise;
      return () => {
        gate = undefined;
        held.resolve();
      };
    },
    kems: [wrap(real[0]), wrap(real[1])] as [PrekeyKem, PrekeyKem],
  };
};

const rejection = async (promise: Promise<unknown>): Promise<unknown> =>
  promise.then(
    () => undefined,
    (error: unknown) => error,
  );

describe("group envelopes", () => {
  test("native and SDK X25519 peers can both send and open an encrypted message", async () => {
    const native = await member("native", { precompute: false });
    const legacy = await member("legacy", { precompute: false });
    // Stock the modern peer's keys before making native X25519 unavailable.
    await stock(native, legacy);
    const generate = crypto.subtle.generateKey.bind(crypto.subtle);
    const missing = spyOn(crypto.subtle, "generateKey").mockImplementation(((
      algorithm: AlgorithmIdentifier,
      extractable: boolean,
      usages: KeyUsage[],
    ) =>
      (typeof algorithm === "string" ? algorithm : algorithm.name) === "X25519"
        ? Promise.reject(new DOMException("Unavailable", "NotSupportedError"))
        : generate(
            algorithm,
            extractable,
            usages,
          )) as typeof crypto.subtle.generateKey);
    const id = messageId(1);
    const payload = text.encode("hello from either implementation");
    try {
      await stock(legacy, native);
      const sealed = await legacy.env.sealKey(id, [native.self]);
      expect(missing).toHaveBeenCalled();
      missing.mockRestore();
      const opened = await native.env.openKey(
        legacy.self,
        id,
        sealed.capsules.get(hex(native.self))!,
      );
      expect(await opened.open(0, await sealed.key.seal(0, payload))).toEqual(
        payload,
      );
    } finally {
      missing.mockRestore();
    }
    const sealed = await native.env.sealKey(id, [legacy.self]);
    const opened = await legacy.env.openKey(
      native.self,
      id,
      sealed.capsules.get(hex(legacy.self))!,
    );
    expect(await opened.open(0, await sealed.key.seal(0, payload))).toEqual(
      payload,
    );
  }, 60_000);

  test("the session entry exports the specified surface", async () => {
    expect(envelopes.GROUP_ENVELOPE_SUITE).toBe(
      "x25519-mlkem1024-hqc5-v510-envelope-v1",
    );
    expect(GROUP_ENVELOPE_SUITE).toBe(envelopes.GROUP_ENVELOPE_SUITE);
    expect(new envelopes.GroupEnvelopeUnknownKey()).toBeInstanceOf(Error);
    expect(typeof envelopes.createGroupEnvelopes).toBe("function");
    const env = await envelopes.createGroupEnvelopes({
      groupAnchor: ANCHOR,
      policyDigest: POLICY,
      self: filled(0x31),
      sign: async () => new Uint8Array(64).fill(7),
    });
    created.push(env);
    const advert = await env.advertise(filled(0x32), 2);
    expect(advert?.length).toBe(HEADER + 2 * ENTRY + 2 + 64);
    expect(await env.advertise(filled(0x32), 2)).toBeNull();
  }, 60_000);

  test("offline: WASM bytes passed in build the module without any loader or network", async () => {
    const { readFileSync } = await import("node:fs");
    const wasmBinary = readFileSync(
      new URL("../../crypto/src/libcrypto.wasm", import.meta.url),
    );
    const fetchBefore = globalThis.fetch;
    let fetched = 0;
    globalThis.fetch = (async () => {
      fetched++;
      throw new Error("no network in this test");
    }) as unknown as typeof fetch;
    try {
      const scope = {
        groupAnchor: ANCHOR,
        policyDigest: POLICY,
        self: filled(0x51),
        sign: async () => new Uint8Array(64).fill(5),
      };
      // The bytes are really used: other bytes fail to build a module.
      await expect(
        envelopes.createGroupEnvelopes(scope, {
          wasmBinary: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 9]),
        }),
      ).rejects.toThrow();
      for (const bytes of [
        Uint8Array.from(wasmBinary),
        Uint8Array.from(wasmBinary).buffer,
      ]) {
        const env = await envelopes.createGroupEnvelopes(scope, {
          wasmBinary: bytes,
        });
        created.push(env);
        const advert = await env.advertise(filled(0x52), 2);
        expect(advert?.length).toBe(HEADER + 2 * ENTRY + 2 + 64);
      }
      expect(fetched).toBe(0);
    } finally {
      globalThis.fetch = fetchBefore;
    }
  }, 60_000);

  test("wire sizes and fields match the specification", async () => {
    const a = await member("a");
    const b = await member("b");
    const advert = (await a.env.advertise(b.self, 7))!;
    expect(advert.length).toBe(HEADER + 7 * ENTRY + 2 + 64);
    expect(advert[0]).toBe(1);
    expect(advert.subarray(1, 65)).toEqual(ANCHOR);
    expect(advert.subarray(65, 129)).toEqual(POLICY);
    expect(advert.subarray(129, 193)).toEqual(a.self);
    expect(advert.subarray(193, 257)).toEqual(b.self);
    expect(advert[273]).toBe(7);
    const view = new DataView(advert.buffer, advert.byteOffset);
    const ids = Array.from({ length: 7 }, (_, i) =>
      view.getBigUint64(HEADER + i * ENTRY),
    );
    for (let i = 1; i < ids.length; i++)
      expect(ids[i]).toBeGreaterThan(ids[i - 1]);
    expect(view.getUint16(HEADER + 7 * ENTRY)).toBe(64);
    // The signature covers everything before its length.
    expect(
      await a.verify(
        advert.slice(0, HEADER + 7 * ENTRY),
        advert.slice(HEADER + 7 * ENTRY + 2),
      ),
    ).toBe(true);
    await b.env.acceptAdvert(a.self, advert, a.verify);
    expect(b.env.available(a.self)).toBe(7);

    const { key, capsules } = await b.env.sealKey(messageId(0), [a.self]);
    expect([...capsules.keys()]).toEqual([hex(a.self)]);
    const capsule = capsules.get(hex(a.self))!;
    expect(capsule.length).toBe(CAPSULE);
    expect(new DataView(capsule.buffer).getBigUint64(0)).toBe(ids[0]);
    const body = await key.seal(0, text.encode("hello"));
    expect(body.length).toBe(5 + 16);
    const opened = await a.env.openKey(b.self, messageId(0), capsule);
    expect(new TextDecoder().decode(await opened.open(0, body))).toBe("hello");
  }, 60_000);

  test("a prekey opens one message once; the cached key lasts until release", async () => {
    const a = await member("a");
    const b = await member("b");
    await stock(a, b, 2);
    const first = await b.env.sealKey(messageId(1), [a.self]);
    const second = await b.env.sealKey(messageId(2), [a.self]);
    expect(b.env.available(a.self)).toBe(0);
    const capsule = first.capsules.get(hex(a.self))!;
    const key = await a.env.openKey(b.self, messageId(1), capsule);
    // The same (from, id) returns the cached key, without the prekey.
    expect(await a.env.openKey(b.self, messageId(1), capsule)).toBe(key);
    // The consumed prekey cannot open the same capsule under another id.
    expect(
      await rejection(a.env.openKey(b.self, messageId(9), capsule)),
    ).toBeInstanceOf(GroupEnvelopeUnknownKey);
    a.env.release(b.self, messageId(1));
    expect(
      await rejection(a.env.openKey(b.self, messageId(1), capsule)),
    ).toBeInstanceOf(GroupEnvelopeUnknownKey);
    expect(
      await a.env.openKey(
        b.self,
        messageId(2),
        second.capsules.get(hex(a.self))!,
      ),
    ).toBeDefined();

    // An empty pool waits; the wait is abortable.
    const abort = new AbortController();
    const waiting = b.env.sealKey(messageId(3), [a.self], abort.signal);
    abort.abort(new Error("stop waiting"));
    expect(((await rejection(waiting)) as Error).message).toBe("stop waiting");
    // A waiting seal continues when the next batch arrives.
    const later = b.env.sealKey(messageId(4), [a.self]);
    await stock(a, b, 2);
    expect((await later).capsules.size).toBe(1);
  }, 60_000);

  test("a new generation replaces older prekeys, and an old capsule names an unknown key", async () => {
    const before = await member("a");
    const b = await member("b");
    await stock(before, b, 2);
    const oldAdvert = (await before.env.advertise(filled(0x77), 2))!;
    const sealed = await b.env.sealKey(messageId(1), [before.self]);
    expect(b.env.available(before.self)).toBe(1);

    // "a" reloads: the same member and identity, a fresh instance and
    // generation.
    await new Promise((resolve) => setTimeout(resolve, 3));
    const after = await member("a", { keys: before.keys });
    const reloaded = (await after.env.advertise(b.self, 2))!;
    await b.env.acceptAdvert(after.self, reloaded, after.verify);
    // The new generation replaced the one unused older prekey.
    expect(b.env.available(after.self)).toBe(2);
    expect(
      await rejection(
        after.env.openKey(
          b.self,
          messageId(1),
          sealed.capsules.get(hex(before.self))!,
        ),
      ),
    ).toBeInstanceOf(GroupEnvelopeUnknownKey);
    // A batch from the older generation is refused.
    const older = (await before.env.advertise(b.self, 7))!;
    await expect(
      b.env.acceptAdvert(before.self, older, before.verify),
    ).rejects.toThrow("older generation");
    expect(b.env.available(after.self)).toBe(2);
    // A batch addressed to someone else is refused.
    await expect(
      b.env.acceptAdvert(before.self, oldAdvert, before.verify),
    ).rejects.toThrow("another scope");
    const fresh = await b.env.sealKey(messageId(2), [after.self]);
    const key = await after.env.openKey(
      b.self,
      messageId(2),
      fresh.capsules.get(hex(after.self))!,
    );
    expect(
      await key.open(0, await fresh.key.seal(0, Uint8Array.of(1, 2, 3))),
    ).toEqual(Uint8Array.of(1, 2, 3));
  }, 60_000);

  test("replayed or older identifiers, a full stock and bad sizes are refused without changing state", async () => {
    const a = await member("a");
    const b = await member("b");
    const first = (await a.env.advertise(b.self, 2))!;
    await b.env.acceptAdvert(a.self, first, a.verify);
    await expect(b.env.acceptAdvert(a.self, first, a.verify)).rejects.toThrow(
      "replays",
    );
    const second = (await a.env.advertise(b.self, 7))!;
    expect(second[273]).toBe(5);
    await b.env.acceptAdvert(a.self, second, a.verify);
    expect(b.env.available(a.self)).toBe(7);
    await expect(b.env.acceptAdvert(a.self, first, a.verify)).rejects.toThrow(
      "replays",
    );
    // Two more fresh identifiers, signed by "a": eight would be unused.
    const top = new DataView(second.buffer).getBigUint64(HEADER + 4 * ENTRY);
    const surplus = await resign(a, first, (bytes) => {
      const view = new DataView(bytes.buffer);
      view.setBigUint64(HEADER, top + 1n);
      view.setBigUint64(HEADER + ENTRY, top + 2n);
    });
    await expect(b.env.acceptAdvert(a.self, surplus, a.verify)).rejects.toThrow(
      "seven",
    );
    expect(b.env.available(a.self)).toBe(7);

    let verified = 0;
    const counting = async (message: Uint8Array, signature: Uint8Array) => {
      verified++;
      return a.verify(message, signature);
    };
    for (const bad of [
      surplus.slice(0, surplus.length - 1),
      Uint8Array.of(...surplus, 0),
      surplus.slice(0, HEADER),
      new Uint8Array(0),
    ])
      await expect(b.env.acceptAdvert(a.self, bad, counting)).rejects.toThrow(
        "size",
      );
    const zeroCount = surplus.slice();
    zeroCount[273] = 0;
    await expect(
      b.env.acceptAdvert(a.self, zeroCount, counting),
    ).rejects.toThrow("size");
    expect(verified).toBe(0);
    expect(b.env.available(a.self)).toBe(7);
  }, 60_000);

  test("overlapping rooms isolate the same sender, recipient and message ID", async () => {
    const aliceA = await member("alice");
    const bobA = await member("bob");
    const anchorB = filled(0xe4);
    const aliceB = await member("alice", {
      keys: aliceA.keys,
      anchor: anchorB,
    });
    const bobB = await member("bob", { keys: bobA.keys, anchor: anchorB });
    const advert = await stock(bobA, aliceA);
    await expect(
      aliceB.env.acceptAdvert(bobB.self, advert!, bobB.verify),
    ).rejects.toThrow("another scope");
    await stock(bobB, aliceB);
    const id = messageId(1);
    async function send(alice: Member, bob: Member, value: string) {
      const { key, capsules } = await alice.env.sealKey(id, [bob.self]);
      try {
        return {
          capsule: capsules.get(hex(bob.self))!,
          body: await key.seal(0, text.encode(value)),
        };
      } finally {
        key.wipe();
      }
    }
    const [a, b] = await Promise.all([
      send(aliceA, bobA, "room A"),
      send(aliceB, bobB, "room B"),
    ]);
    async function receive(bob: Member, record: typeof a) {
      const key = await bob.env.openKey(aliceA.self, id, record.capsule);
      return key.open(0, record.body);
    }
    await expect(receive(bobA, b)).rejects.toThrow();
    await expect(receive(bobB, a)).rejects.toThrow();
    expect(await receive(bobA, a)).toEqual(text.encode("room A"));
    expect(await receive(bobB, b)).toEqual(text.encode("room B"));
    // Both receivers now have their own message in the retransmission cache.
    await expect(receive(bobA, b)).rejects.toThrow();
    await expect(receive(bobB, a)).rejects.toThrow();
  }, 60_000);

  test("a wrong addressee, sender, scope or signature is refused", async () => {
    const a = await member("a");
    const b = await member("b");
    const c = await member("c");
    const stranger = await member("d", { policy: filled(0xc3) });
    const toC = (await a.env.advertise(c.self, 2))!;
    await expect(b.env.acceptAdvert(a.self, toC, a.verify)).rejects.toThrow(
      "another scope",
    );
    const toB = (await a.env.advertise(b.self, 2))!;
    await expect(b.env.acceptAdvert(c.self, toB, c.verify)).rejects.toThrow(
      "another scope",
    );
    await expect(
      b.env.acceptAdvert(a.self, toB, async () => false),
    ).rejects.toThrow("signature");
    const tampered = toB.slice();
    tampered[HEADER + 100] ^= 1;
    await expect(
      b.env.acceptAdvert(a.self, tampered, a.verify),
    ).rejects.toThrow("signature");
    const foreign = (await stranger.env.advertise(b.self, 2))!;
    await expect(
      b.env.acceptAdvert(stranger.self, foreign, stranger.verify),
    ).rejects.toThrow("another scope");
    expect(b.env.available(a.self)).toBe(0);
    await b.env.acceptAdvert(a.self, toB, a.verify);
    expect(b.env.available(a.self)).toBe(2);
    await expect(a.env.advertise(a.self, 2)).rejects.toThrow("itself");
    await expect(a.env.advertise(b.self, 3 as unknown as 2)).rejects.toThrow(
      "2 or 7",
    );
  }, 60_000);

  test("X25519, ML-KEM-1024 and HQC-5 are each required, and a failed open consumes nothing", async () => {
    const a = await member("a");
    const b = await member("b");
    await stock(a, b, 2);
    const { key, capsules } = await b.env.sealKey(messageId(5), [a.self]);
    const capsule = capsules.get(hex(a.self))!;
    const body = await key.seal(0, text.encode("secret"));
    const at = {
      x25519: 8 + 1,
      mlkem: 8 + 32 + 100,
      hqc: 8 + 32 + 1568 + 5000,
      nonce: CAPSULE - 48 - 3,
      wrapped: CAPSULE - 5,
    };
    for (const [part, offset] of Object.entries(at)) {
      const bad = capsule.slice();
      bad[offset] ^= 1;
      const error = (await rejection(
        a.env.openKey(b.self, messageId(5), bad),
      )) as Error;
      expect(error).toBeInstanceOf(Error);
      expect(error.message, part).toBe(
        "The group capsule failed to authenticate",
      );
    }
    // Bound to the message ID.
    expect(
      ((await rejection(a.env.openKey(b.self, messageId(6), capsule))) as Error)
        .message,
    ).toBe("The group capsule failed to authenticate");
    expect(
      await rejection(a.env.openKey(b.self, messageId(5), capsule.slice(1))),
    ).toBeInstanceOf(Error);
    // Still unused: the genuine capsule opens.
    const opened = await a.env.openKey(b.self, messageId(5), capsule);
    expect(new TextDecoder().decode(await opened.open(0, body))).toBe("secret");
    await expect(opened.open(1, body)).rejects.toThrow();
  }, 60_000);

  test("content keys bind the index, never reuse a nonce for other content, and wipe", async () => {
    const a = await member("a");
    const b = await member("b");
    await stock(a, b, 2);
    const { key, capsules } = await b.env.sealKey(messageId(7), [a.self]);
    const zero = await key.seal(0, Uint8Array.of(1));
    expect(await key.seal(0, Uint8Array.of(1))).toEqual(zero);
    await expect(key.seal(0, Uint8Array.of(2))).rejects.toThrow(
      "already sealed",
    );
    const one = await key.seal(1, Uint8Array.of(2));
    await expect(key.seal(-1, Uint8Array.of(2))).rejects.toThrow("index");
    const received = await a.env.openKey(
      b.self,
      messageId(7),
      capsules.get(hex(a.self))!,
    );
    expect(await received.open(1, one)).toEqual(Uint8Array.of(2));
    await expect(received.open(0, one)).rejects.toThrow();
    await expect(received.seal(2, Uint8Array.of(3))).rejects.toThrow(
      "cannot seal",
    );
    key.wipe();
    received.wipe();
    await expect(key.seal(2, Uint8Array.of(3))).rejects.toThrow("wiped");
    await expect(received.open(0, zero)).rejects.toThrow("wiped");
  }, 60_000);

  test("dropPeer and destroy wipe secrets and reject pending waits", async () => {
    const instrumented = instrumentedKems();
    const a = await member("a", { kems: instrumented.kems });
    const b = await member("b");
    const c = await member("c");
    await stock(a, b, 2);
    await stock(a, c, 2);
    expect(instrumented.pairs.length).toBe(8);
    const sealed = await b.env.sealKey(messageId(1), [a.self]);
    const waitingOnB = c.env.sealKey(messageId(2), [b.self]);

    a.env.dropPeer(b.self);
    for (const pair of instrumented.pairs.slice(0, 4)) {
      expect(pair.destroyed).toBe(true);
      expect(pair.secretKey.some(Boolean)).toBe(false);
    }
    expect(instrumented.pairs[4].destroyed).toBe(false);
    expect(
      await rejection(
        a.env.openKey(b.self, messageId(1), sealed.capsules.get(hex(a.self))!),
      ),
    ).toBeInstanceOf(GroupEnvelopeUnknownKey);

    c.env.dropPeer(b.self);
    expect(((await rejection(waitingOnB)) as Error).message).toBe(
      "The member left the group",
    );

    const waitingOnC = a.env.sealKey(messageId(3), [c.self]);
    a.env.destroy();
    expect(((await rejection(waitingOnC)) as Error).message).toContain(
      "destroyed",
    );
    for (const pair of instrumented.pairs) {
      expect(pair.destroyed).toBe(true);
      expect(pair.secretKey.some(Boolean)).toBe(false);
    }
    expect(() => a.env.available(b.self)).toThrow("destroyed");
    await expect(a.env.advertise(b.self, 2)).rejects.toThrow("destroyed");
  }, 60_000);

  test("adverts and seals never wait behind a slow decapsulation", async () => {
    const instrumented = instrumentedKems();
    const a = await member("a", { kems: instrumented.kems });
    const b = await member("b");
    await stock(a, b, 2);
    const sealed = await b.env.sealKey(messageId(1), [a.self]);
    const release = instrumented.hold();
    const opening = a.env.openKey(
      b.self,
      messageId(1),
      sealed.capsules.get(hex(a.self))!,
    );
    let opened = false;
    void opening.then(() => (opened = true));
    // While "a" is stuck decapsulating, it still accepts and makes adverts
    // with the same member, and seals to it.
    await stock(b, a, 7);
    expect(a.env.available(b.self)).toBe(7);
    const out = await a.env.sealKey(messageId(2), [b.self]);
    expect(out.capsules.size).toBe(1);
    expect(opened).toBe(false);
    release();
    await opening;
    expect(opened).toBe(true);
  }, 60_000);

  test("a peer's new generation makes this side forget its outstanding prekeys there", async () => {
    const a = await member("a");
    const before = await member("b");
    await stock(a, before, 7);
    await stock(before, a, 7);
    expect(await a.env.advertise(before.self, 7)).toBeNull();
    // Sealed by the old instance of b to one of a's prekeys.
    const sealed = await before.env.sealKey(messageId(1), [a.self]);

    await new Promise((resolve) => setTimeout(resolve, 3));
    const after = await member("b", { keys: before.keys });
    await stock(after, a, 7);
    expect(a.env.available(after.self)).toBe(7);
    const fresh = (await a.env.advertise(after.self, 7))!;
    expect(fresh[273]).toBe(7);
    await after.env.acceptAdvert(a.self, fresh, a.verify);
    expect(
      await rejection(
        a.env.openKey(
          before.self,
          messageId(1),
          sealed.capsules.get(hex(a.self))!,
        ),
      ),
    ).toBeInstanceOf(GroupEnvelopeUnknownKey);
    // The new instance seals to a's new prekeys.
    const next = await after.env.sealKey(messageId(2), [a.self]);
    expect(
      await a.env.openKey(
        after.self,
        messageId(2),
        next.capsules.get(hex(a.self))!,
      ),
    ).toBeDefined();
  }, 120_000);

  test("advertise returns null without signing when nothing is needed", async () => {
    let signed = 0;
    const a = await member("a");
    const counting = await openGroupEnvelopes(module, {
      groupAnchor: ANCHOR,
      policyDigest: POLICY,
      self: a.self,
      sign: async () => {
        signed++;
        return new Uint8Array(64).fill(1);
      },
    });
    created.push(counting);
    const peer = filled(0x44);
    expect(await counting.advertise(peer, 2)).not.toBeNull();
    expect(signed).toBe(1);
    expect(await counting.advertise(peer, 2)).toBeNull();
    expect(signed).toBe(1);
    expect((await counting.advertise(peer, 7))![273]).toBe(5);
    expect(await counting.advertise(peer, 7)).toBeNull();
    expect(await counting.advertise(peer, 2)).toBeNull();
    expect(signed).toBe(2);
  }, 60_000);

  test("after dropPeer only a strictly newer generation is accepted, and a future one never", async () => {
    const a = await member("a");
    const older = await member("b");
    await new Promise((resolve) => setTimeout(resolve, 3));
    const b = await member("b", { keys: older.keys });
    const first = (await b.env.advertise(a.self, 2))!;
    await a.env.acceptAdvert(b.self, first, b.verify);
    a.env.dropPeer(b.self);
    expect(a.env.available(b.self)).toBe(0);
    // Replays and batches of an equal or older generation are refused and
    // change nothing.
    await expect(a.env.acceptAdvert(b.self, first, b.verify)).rejects.toThrow(
      "not newer",
    );
    const sameGeneration = (await b.env.advertise(a.self, 7))!;
    await expect(
      a.env.acceptAdvert(b.self, sameGeneration, b.verify),
    ).rejects.toThrow("not newer");
    const olderGeneration = (await older.env.advertise(a.self, 2))!;
    await expect(
      a.env.acceptAdvert(b.self, olderGeneration, b.verify),
    ).rejects.toThrow("older generation");
    expect(a.env.available(b.self)).toBe(0);

    // "b" resets the pair too: its next batch is a newer generation.
    b.env.dropPeer(a.self);
    const reset = (await b.env.advertise(a.self, 2))!;
    expect(
      Buffer.compare(reset.subarray(257, 273), first.subarray(257, 273)),
    ).toBe(1);
    await a.env.acceptAdvert(b.self, reset, b.verify);
    expect(a.env.available(b.self)).toBe(2);
    // A reload is a newer generation as well.
    await new Promise((resolve) => setTimeout(resolve, 3));
    const reloaded = await member("b", { keys: older.keys });
    a.env.dropPeer(b.self);
    await stock(reloaded, a, 2);
    expect(a.env.available(b.self)).toBe(2);

    // A generation more than five minutes ahead of this clock is refused.
    const now = Date.now;
    Date.now = () => now() + 6 * 60_000;
    let future: Member;
    try {
      future = await member("b", { keys: older.keys });
    } finally {
      Date.now = now;
    }
    await expect(stock(future, a, 7)).rejects.toThrow("future");
    expect(a.env.available(b.self)).toBe(2);
  }, 120_000);

  test("a reset the peer answers with a newer generation keeps the batch made after the drop", async () => {
    const a = await member("a");
    const b = await member("b");
    await stock(a, b, 2);
    await stock(b, a, 2);
    // "a" counts prekeys at "b" that "b" no longer has, and starts the pair
    // again: it drops "b" and sends a fresh batch (a reset).
    a.env.dropPeer(b.self);
    const fresh = (await a.env.advertise(b.self, 7))!;
    // "b" answers as a room does: it drops "a" too, takes the batch, and
    // sends a batch of its own, of a newer generation.
    b.env.dropPeer(a.self);
    await b.env.acceptAdvert(a.self, fresh, a.verify);
    expect(b.env.available(a.self)).toBe(7);
    await stock(b, a, 2);
    // "b" holds the batch "a" made after the drop: "a" still opens it.
    const sealed = await b.env.sealKey(messageId(1), [a.self]);
    const opened = await a.env.openKey(
      b.self,
      messageId(1),
      sealed.capsules.get(hex(a.self))!,
    );
    const body = Uint8Array.of(1, 2, 3);
    expect(await opened.open(0, await sealed.key.seal(0, body))).toEqual(body);
    // A newer generation that answers no drop of this side's still means
    // the peer lost what it held: "a" forgets that batch and makes another.
    expect(await a.env.advertise(b.self, 2)).toBeNull();
    b.env.dropPeer(a.self);
    await stock(b, a, 2);
    expect(await a.env.advertise(b.self, 2)).not.toBeNull();
  }, 120_000);

  test("capsules are keyed by the recipients' lowercase hex digests, and indices are safe integers", async () => {
    const a = await member("a");
    const b = await member("b");
    const c = await member("c");
    await stock(a, c, 2);
    await stock(b, c, 2);
    const { key, capsules } = await c.env.sealKey(messageId(3), [
      b.self,
      a.self,
    ]);
    expect([...capsules.keys()]).toEqual([hex(b.self), hex(a.self)]);
    for (const name of capsules.keys())
      expect(name).toMatch(/^[0-9a-f]{128}$/u);
    const last = Number.MAX_SAFE_INTEGER;
    const sealed = await key.seal(last, Uint8Array.of(9));
    const opened = await a.env.openKey(
      c.self,
      messageId(3),
      capsules.get(hex(a.self))!,
    );
    expect(await opened.open(last, sealed)).toEqual(Uint8Array.of(9));
    for (const bad of [-1, 1.5, Number.NaN, Infinity, 2 ** 53]) {
      await expect(key.seal(bad, Uint8Array.of(1))).rejects.toThrow(RangeError);
      await expect(opened.open(bad, sealed)).rejects.toThrow(RangeError);
    }
  }, 60_000);

  test("three members: a forwarder that is not a recipient cannot open what it relays", async () => {
    const a = await member("a");
    // Prekey identifiers start at the instance's start millisecond << 16, so
    // B and C start in one pinned millisecond: B then holds a prekey under
    // every identifier A seals to C with.
    const startedAt = Date.now();
    const clock = spyOn(Date, "now").mockReturnValue(startedAt);
    let b: Member;
    let c: Member;
    try {
      b = await member("b");
      c = await member("c");
    } finally {
      clock.mockRestore();
    }
    // C and B both stock A; B also holds prekeys with the same identifiers.
    await stock(c, a, 2);
    await stock(b, a, 2);
    const plaintext = text.encode("A to C through B, end to end");
    const { key, capsules } = await a.env.sealKey(messageId(10), [c.self]);
    const body = await key.seal(0, plaintext);
    key.wipe();
    // What B forwards: the body and C's capsule, never plaintext.
    const relayed = { body, capsule: capsules.get(hex(c.self))! };
    const contains = (haystack: Uint8Array, needle: Uint8Array) =>
      hex(haystack).includes(hex(needle));
    expect(contains(relayed.body, plaintext.subarray(0, 12))).toBe(false);
    expect(contains(relayed.capsule, plaintext.subarray(0, 12))).toBe(false);
    expect(capsules.has(hex(b.self))).toBe(false);
    // B holds its own prekey under the same identifier; it cannot open the
    // capsule, and the attempt spends nothing (B opens with it below).
    const attempt = (await rejection(
      b.env.openKey(a.self, messageId(10), relayed.capsule),
    )) as Error;
    expect(attempt.message).toBe("The group capsule failed to authenticate");
    // C reads it.
    const opened = await c.env.openKey(a.self, messageId(10), relayed.capsule);
    expect(await opened.open(0, relayed.body)).toEqual(plaintext);

    // With B also a recipient, B opens only its own capsule.
    const both = await a.env.sealKey(messageId(11), [b.self, c.self]);
    const toB = both.capsules.get(hex(b.self))!;
    expect(new DataView(toB.buffer).getBigUint64(0)).toBe(
      new DataView(relayed.capsule.buffer).getBigUint64(0),
    );
    const toC = both.capsules.get(hex(c.self))!;
    expect(
      ((await rejection(b.env.openKey(a.self, messageId(11), toC))) as Error)
        .message,
    ).toBe("The group capsule failed to authenticate");
    const atB = await b.env.openKey(a.self, messageId(11), toB);
    const atC = await c.env.openKey(a.self, messageId(11), toC);
    const shared = await both.key.seal(0, plaintext);
    expect(await atB.open(0, shared)).toEqual(plaintext);
    expect(await atC.open(0, shared)).toEqual(plaintext);
  }, 120_000);
});

const until = async (condition: () => boolean, ms = 10_000): Promise<void> => {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition timed out");
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
};

/**
 * Real ML-KEM-1024 and HQC-5 whose encapsulation coins come from the public
 * key, recording every encapsulation. `hold` gates and `slow` delays them.
 */
const deterministicKems = () => {
  const backends = [
    createMlKemBackend(module, ML_KEM_1024_SUITE),
    createHqc5Backend(module),
  ] as const;
  const encapsulations: MlKemEncapsulation[] = [];
  let gate: Promise<void> | undefined;
  let delayMs = 0;
  const wrap = (kem: (typeof backends)[number], index: number): PrekeyKem => ({
    suite: kem.suite,
    generateKeyPair: () => kem.generateKeyPair(),
    async encapsulate(publicKey) {
      await gate;
      if (delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs));
      const input = new Uint8Array(1 + publicKey.length);
      input[0] = index;
      input.set(publicKey, 1);
      const coins = await sha512(input);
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
      PrekeyKem,
      PrekeyKem,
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
const wipedCount = (list: readonly MlKemEncapsulation[]): number =>
  list.filter(
    (result) => result.destroyed && !result.sharedSecret.some(Boolean),
  ).length;

describe("precomputed group encapsulations", () => {
  test("precomputed and inline encapsulations produce the same capsule", async () => {
    const a = await member("a");
    const early = deterministicKems();
    const inline = deterministicKems();
    const precomputing = await member("b", {
      kems: early.kems,
      precompute: true,
    });
    const computing = await member("b", {
      kems: inline.kems,
      precompute: false,
      keys: precomputing.keys,
    });
    const advert = (await a.env.advertise(precomputing.self, 2))!;

    // One fixed ephemeral X25519 pair and fixed random bytes (content key,
    // AES-GCM nonce) make the two senders' capsules comparable.
    const ephemeral = (await crypto.subtle.generateKey(
      { name: "X25519" },
      false,
      ["deriveBits"],
    )) as CryptoKeyPair;
    const generateKey = crypto.subtle.generateKey.bind(crypto.subtle);
    const x25519 = spyOn(crypto.subtle, "generateKey").mockImplementation(((
      algorithm: AlgorithmIdentifier,
      ...rest: [boolean, KeyUsage[]]
    ) =>
      (algorithm as { name?: string }).name === "X25519"
        ? Promise.resolve(ephemeral)
        : generateKey(
            algorithm as AlgorithmIdentifier,
            ...rest,
          )) as unknown as typeof crypto.subtle.generateKey);
    const random = spyOn(crypto, "getRandomValues").mockImplementation(
      <T extends ArrayBufferView | null>(array: T): T => {
        if (array)
          new Uint8Array(array.buffer, array.byteOffset, array.byteLength).fill(
            0x5a,
          );
        return array;
      },
    );
    let sealed: Awaited<ReturnType<GroupEnvelopes["sealKey"]>>[];
    try {
      await precomputing.env.acceptAdvert(a.self, advert, a.verify);
      await computing.env.acceptAdvert(a.self, advert, a.verify);
      await until(() => early.encapsulations.length === 2 * 2);
      expect(inline.encapsulations.length).toBe(0);
      sealed = [
        await precomputing.env.sealKey(messageId(1), [a.self]),
        await computing.env.sealKey(messageId(1), [a.self]),
      ];
    } finally {
      random.mockRestore();
      x25519.mockRestore();
    }
    const capsule = sealed[0].capsules.get(hex(a.self))!;
    expect(capsule.length).toBe(CAPSULE);
    expect(capsule).toEqual(sealed[1].capsules.get(hex(a.self))!);
    expect(inline.encapsulations.length).toBe(2);
    const opened = await a.env.openKey(
      precomputing.self,
      messageId(1),
      capsule,
    );
    const body = await sealed[1].key.seal(0, text.encode("same bytes"));
    expect(await opened.open(0, body)).toEqual(text.encode("same bytes"));
    // The used shared secrets are wiped; the second prekey's wait.
    expect(wipedCount(early.encapsulations)).toBe(2);
    expect(wipedCount(inline.encapsulations)).toBe(2);
  }, 60_000);

  test("precomputed secrets are wiped on use, replacement, dropPeer and destroy, also when they finish late", async () => {
    const kems = deterministicKems();
    const b = await member("b", { kems: kems.kems });
    const a = await member("a");
    await stock(a, b, 2);
    await until(() => kems.encapsulations.length === 4);
    await b.env.sealKey(messageId(1), [a.self]);
    expect(wipedCount(kems.encapsulations)).toBe(2);

    // A newer generation of "a" replaces the held prekey it had prepared.
    await new Promise((resolve) => setTimeout(resolve, 3));
    const reloaded = await member("a", { keys: a.keys });
    await stock(reloaded, b, 2);
    expect(wipedCount(kems.encapsulations)).toBe(4);
    await until(() => kems.encapsulations.length === 8);

    b.env.dropPeer(a.self);
    expect(wipedCount(kems.encapsulations)).toBe(8);

    // Encapsulations still running when the instance is destroyed are wiped
    // as soon as they finish.
    const release = kems.hold();
    await new Promise((resolve) => setTimeout(resolve, 3));
    const newer = await member("a", { keys: a.keys });
    await stock(newer, b, 7);
    b.env.destroy();
    release();
    await until(() => kems.encapsulations.length === 8 + 2 * 7);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(wipedCount(kems.encapsulations)).toBe(kems.encapsulations.length);
  }, 60_000);

  test("a seal that fails wipes what it used and prepares its returned prekeys again", async () => {
    const kems = deterministicKems();
    const b = await member("b", { kems: kems.kems });
    const a = await member("a");
    const c = await member("c");
    await stock(a, b, 2);
    // c's first prekey carries a low-order X25519 key: no seal can use it.
    const advert = (await c.env.advertise(b.self, 2))!;
    const bad = await resign(c, advert, (message) =>
      message.fill(0, HEADER + 8, HEADER + 8 + 32),
    );
    await b.env.acceptAdvert(c.self, bad, c.verify);
    await until(() => kems.encapsulations.length === 2 * 3);
    const error = await rejection(
      b.env.sealKey(messageId(1), [a.self, c.self]),
    );
    expect(error).toBeInstanceOf(Error);
    expect(b.env.available(a.self)).toBe(2);
    // a's prepared encapsulation was used, wiped once its wrap finished, and
    // made again for the returned prekey.
    await until(() => wipedCount(kems.encapsulations) === 2);
    await until(() => kems.encapsulations.length === 2 * 4);
    const sealed = await b.env.sealKey(messageId(2), [a.self]);
    expect(
      await a.env.openKey(
        b.self,
        messageId(2),
        sealed.capsules.get(hex(a.self))!,
      ),
    ).toBeDefined();
    expect(wipedCount(kems.encapsulations)).toBe(4);
  }, 60_000);

  test("once precomputed, a seal only derives and encrypts", async () => {
    const a = await member("a");
    const early = deterministicKems();
    const inline = deterministicKems();
    early.slow(150);
    inline.slow(150);
    const precomputing = await member("b1", {
      kems: early.kems,
      precompute: true,
    });
    const computing = await member("b2", {
      kems: inline.kems,
      precompute: false,
    });
    await stock(a, precomputing, 2);
    await stock(a, computing, 2);
    await until(() => early.encapsulations.length === 4);
    const latency = async (sender: Member, n: number) => {
      const started = performance.now();
      await sender.env.sealKey(messageId(n), [a.self]);
      return performance.now() - started;
    };
    expect(await latency(precomputing, 1)).toBeLessThan(100);
    expect(await latency(computing, 1)).toBeGreaterThanOrEqual(2 * 150 - 5);

    // The production backends, real HQC-5 included.
    const real = [
      await member("c1", { precompute: true }),
      await member("c2", { precompute: false }),
    ];
    for (const sender of real) await stock(a, sender, 7);
    await new Promise((resolve) => setTimeout(resolve, 500));
    const samples = [[], []] as number[][];
    for (let i = 0; i < 7; i++)
      for (const [k, sender] of real.entries())
        samples[k].push(await latency(sender, 10 + i));
    const median = (values: number[]) =>
      values.sort((x, y) => x - y)[values.length >> 1];
    console.log(
      `sealKey median, one recipient, real HQC-5: precomputed ${median(samples[0]).toFixed(2)} ms, ` +
        `inline ${median(samples[1]).toFixed(2)} ms`,
    );
    expect(median(samples[0])).toBeLessThan(median(samples[1]));
  }, 60_000);

  test("at most 64 encapsulations are precomputed at once", async () => {
    let encapsulated = 0;
    const real = [selectMessageMlKem(module), createHqc5Backend(module)];
    const counting: [PrekeyKem, PrekeyKem] = [
      {
        suite: real[0].suite,
        generateKeyPair: () => real[0].generateKeyPair(),
        encapsulate: (publicKey) => {
          encapsulated++;
          return real[0].encapsulate(publicKey);
        },
        decapsulate: (ciphertext, secretKey) =>
          real[0].decapsulate(ciphertext, secretKey),
      },
      real[1],
    ];
    const b = await member("b", { kems: counting });
    const peers: Member[] = [];
    for (let i = 0; i < 10; i++) {
      const peer = await member(`peer-${String(i)}`);
      await stock(peer, b, 7);
      peers.push(peer);
    }
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(encapsulated).toBe(64);
    // A seal uses prepared material and frees its place for a held prekey.
    await b.env.sealKey(messageId(1), [peers[0].self]);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(encapsulated).toBe(65);
  }, 60_000);
});
