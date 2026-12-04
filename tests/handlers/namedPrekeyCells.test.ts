import { afterEach, beforeAll, describe, expect, test } from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import { initRatchet } from "../../src/cryptography/ratchet";
import { getMerkleProof, getMerkleRoot } from "../../src/cryptography/merkle";
import {
  createNamedPrekeys,
  NAMED_PREKEY_POOL_DIRECT,
} from "../../src/cryptography/namedPrekeys";
import { crypto_hash_sha512_BYTES } from "../../src/cryptography/interfaces";
import { hashMerkleLeafWasm } from "../../src/utils/leafHash";
import {
  createMessageChunkSealer,
  decryptMessageChunk,
  TransferCellBindings,
} from "../../src/handlers/messageChunkCrypto";
import {
  advanceSendingRatchet,
  decryptChunkWithLiveRatchet,
} from "../../src/handlers/ratchetPersist";
import { SparsePqHealingState } from "../../src/handlers/pqHealingRuntime";
import {
  CHUNK_LEN,
  DECRYPTED_LEN,
  FRAME_TYPE_CHUNK,
  FRAME_TYPE_PREKEY_CHUNK,
  METADATA_LEN,
  NAMED_PREKEY_START_BYTES,
  PROOF_LEN,
  RATCHET_ROOT_SUITE_MLKEM1024,
  WIRE_CHUNK_FRAME_LEN,
} from "../../src/utils/constants";

import type { ConfirmedMessagePolicy } from "../../src/cryptography/confirmedMessageChannel";
import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type { NamedPrekeys } from "../../src/cryptography/namedPrekeys";
import type { IRTCPeerConnection } from "../../src/api/webrtc/interfaces";

let module: LibCrypto;
beforeAll(async () => {
  module = await loadTestModule();
});

const ROOM = "room-named";
const rand = (n: number): Uint8Array =>
  crypto.getRandomValues(new Uint8Array(n));
const digest = (byte: number): Uint8Array => new Uint8Array(64).fill(byte);
const policy = (initiator: boolean): ConfirmedMessagePolicy => ({
  roomAnchor: digest(1),
  epoch: 5n,
  policyDigest: digest(31),
  localMember: digest(initiator ? 41 : 42),
  remoteMember: digest(initiator ? 42 : 41),
  suite: "mlkem1024-hqc5-v510-v1",
});
const persistNoop = async (): Promise<void> => {};

/** K staged cells sharing one root; cell 0 keeps its capsule padding zero. */
const stageNamedMessage = async (K: number) => {
  const datas = Array.from({ length: K }, (_, index) => {
    const data = rand(CHUNK_LEN);
    if (index === 0) data.fill(0, CHUNK_LEN - NAMED_PREKEY_START_BYTES);
    return data;
  });
  const leaves = new Uint8Array(K * crypto_hash_sha512_BYTES);
  datas.forEach((data, index) =>
    leaves.set(
      hashMerkleLeafWasm(data, module),
      index * crypto_hash_sha512_BYTES,
    ),
  );
  const root = await getMerkleRoot(leaves, module);
  const plaintexts: Uint8Array[] = [];
  for (const data of datas) {
    const plaintext = new Uint8Array(DECRYPTED_LEN);
    plaintext.set(
      await getMerkleProof(
        leaves,
        hashMerkleLeafWasm(data, module),
        module,
        PROOF_LEN,
      ),
      METADATA_LEN,
    );
    plaintext.set(data, METADATA_LEN + PROOF_LEN);
    plaintexts.push(plaintext);
  }
  return { root, plaintexts, bindings: new TransferCellBindings(K, root) };
};

interface Session {
  sender: IRTCPeerConnection;
  receiver: IRTCPeerConnection;
  senderPrekeys: NamedPrekeys;
  receiverPrekeys: NamedPrekeys;
  /** Deliver every queued control packet, in order. */
  flush: () => Promise<void>;
  destroy: () => void;
}

const sessions: Session[] = [];
afterEach(() => {
  for (const session of sessions.splice(0)) session.destroy();
});

/** One freshly authenticated named edge generation, sender → receiver. */
const authenticate = async (exporterByte: number): Promise<Session> => {
  const seed = rand(32);
  const receiverRatchet = initRatchet(
    seed,
    false,
    null,
    module,
    RATCHET_ROOT_SUITE_MLKEM1024,
  );
  const senderRatchet = initRatchet(
    Uint8Array.from(seed),
    true,
    receiverRatchet.dhSelfPub,
    module,
    RATCHET_ROOT_SUITE_MLKEM1024,
  );
  const runtime = (initiator: boolean) =>
    new SparsePqHealingState({
      module,
      pqMode: "hybrid-mlkem1024",
      rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
      binding: new Uint8Array(32).fill(0x42),
      rootKey: new Uint8Array(32).fill(0x19),
      nextOfferer: initiator ? "local" : "remote",
      amInitiator: initiator,
      now: 1_000,
    });
  const senderPrekeys = await createNamedPrekeys(
    module,
    digest(exporterByte),
    true,
    policy(true),
  );
  const receiverPrekeys = await createNamedPrekeys(
    module,
    digest(exporterByte),
    false,
    policy(false),
  );
  const queue: Array<() => Promise<void>> = [];
  // A direct-sized pool: one consumed prekey does not trigger a refill.
  const direct = () => NAMED_PREKEY_POOL_DIRECT;
  await Promise.all([
    senderPrekeys.start(
      (packet) => queue.push(() => receiverPrekeys.accept(packet)),
      direct,
    ),
    receiverPrekeys.start(
      (packet) => queue.push(() => senderPrekeys.accept(packet)),
      direct,
    ),
  ]);
  const flush = async () => {
    while (queue.length) await queue.shift()!();
  };
  await flush();
  const edge = (
    ratchetState: typeof senderRatchet,
    pq: SparsePqHealingState,
    prekeys: NamedPrekeys,
  ) =>
    ({
      roomId: ROOM,
      withPeerId: "peer",
      withPeerPublicKey: "aa".repeat(32),
      ratchetState,
      pqHealingState: pq,
      messageKeyCache: pq.activeReceiveKeys,
      namedPrekeys: prekeys,
    }) as unknown as IRTCPeerConnection;
  const senderPq = runtime(true);
  const receiverPq = runtime(false);
  const session: Session = {
    sender: edge(senderRatchet, senderPq, senderPrekeys),
    receiver: edge(receiverRatchet, receiverPq, receiverPrekeys),
    senderPrekeys,
    receiverPrekeys,
    flush,
    destroy: () => {
      senderPrekeys.destroy();
      receiverPrekeys.destroy();
      senderPq.destroy();
      receiverPq.destroy();
    },
  };
  sessions.push(session);
  return session;
};

const sealerFor = async (
  session: Session,
  root: Uint8Array,
  bindings: TransferCellBindings,
) => {
  const step = await advanceSendingRatchet(
    session.sender,
    ROOM,
    module,
    persistNoop,
    undefined,
    root,
  );
  return {
    step,
    sealer: createMessageChunkSealer(
      step.messageKey,
      step.header,
      step.pqContext,
      module,
      bindings,
    ),
  };
};

const receive = (session: Session, frame: Uint8Array, root: Uint8Array) =>
  decryptChunkWithLiveRatchet(
    session.receiver,
    ROOM,
    frame,
    session.receiver.messageKeyCache!,
    root,
    module,
    persistNoop,
  );

describe("named prekey cells", () => {
  test("a malformed first cell never consumes the prekey; the genuine one does, and its duplicate yields the original receipt", async () => {
    const session = await authenticate(8);
    const { root, plaintexts, bindings } = await stageNamedMessage(2);
    const { step, sealer } = await sealerFor(session, root, bindings);
    const first = await sealer.seal(plaintexts[0], root, 0);
    expect(first.length).toBe(WIRE_CHUNK_FRAME_LEN);
    expect(first[0]).toBe(FRAME_TYPE_PREKEY_CHUNK);
    // The capsule rides where the staged padding was, after the AEAD tag.
    expect(
      first.subarray(WIRE_CHUNK_FRAME_LEN - NAMED_PREKEY_START_BYTES),
    ).toEqual(step.pqContext!.capsule!);
    const pool = session.receiverPrekeys.pool.local;
    expect(pool).toBe(NAMED_PREKEY_POOL_DIRECT);
    const receivedBefore = session.receiver.ratchetState!.Nr;

    // A broken capsule opens no key at all.
    const brokenCapsule = first.slice();
    brokenCapsule[WIRE_CHUNK_FRAME_LEN - 10] ^= 1;
    expect((await receive(session, brokenCapsule, root)).ok).toBe(false);
    // A genuine capsule with a broken AEAD body opens a candidate only.
    const brokenAead = first.slice();
    brokenAead[500] ^= 1;
    expect((await receive(session, brokenAead, root)).ok).toBe(false);
    // An outer type rewritten to an ordinary chunk fails its AAD.
    const retyped = first.slice();
    retyped[0] = FRAME_TYPE_CHUNK;
    expect((await receive(session, retyped, root)).ok).toBe(false);
    // Authentic AEAD over a cell whose Merkle proof does not verify.
    const badProof = plaintexts[0].slice();
    badProof[METADATA_LEN + 10] ^= 1;
    const forger = createMessageChunkSealer(
      step.messageKey,
      step.header,
      step.pqContext,
      module,
      new TransferCellBindings(2, root),
    );
    const unverifiable = await forger.seal(badProof, root, 0);
    const refused = await receive(session, unverifiable, root);
    expect(refused.ok).toBe(false);
    expect(refused.stateAdvanced).toBe(false);
    expect(session.receiverPrekeys.pool.local).toBe(pool);
    expect(session.receiver.ratchetState!.Nr).toBe(receivedBefore);

    const accepted = await receive(session, first, root);
    expect(accepted.ok).toBe(true);
    expect(accepted.stateAdvanced).toBe(true);
    expect(session.receiverPrekeys.pool.local).toBe(pool - 1);
    const receipt = accepted.decrypted!.slice(
      METADATA_LEN,
      METADATA_LEN + crypto_hash_sha512_BYTES,
    );

    const duplicate = await receive(session, first, root);
    expect(duplicate.ok).toBe(true);
    expect(duplicate.stateAdvanced).toBe(false);
    expect(
      duplicate.decrypted!.slice(
        METADATA_LEN,
        METADATA_LEN + crypto_hash_sha512_BYTES,
      ),
    ).toEqual(receipt);
    expect(session.receiverPrekeys.pool.local).toBe(pool - 1);

    const second = await sealer.seal(plaintexts[1], root, 1);
    expect(second[0]).toBe(FRAME_TYPE_CHUNK);
    expect((await receive(session, second, root)).ok).toBe(true);
    sealer.wipe();
    forger.wipe();
  }, 60_000);

  test("a later cell before the first is dropped, then recovered by a byte-identical retransmission", async () => {
    const session = await authenticate(9);
    const { root, plaintexts, bindings } = await stageNamedMessage(3);
    const { sealer } = await sealerFor(session, root, bindings);
    const first = await sealer.seal(plaintexts[0], root, 0);
    const second = await sealer.seal(plaintexts[1], root, 1);
    const third = await sealer.seal(plaintexts[2], root, 2);
    const pool = session.receiverPrekeys.pool.local;

    const early = await receive(session, second, root);
    expect(early.ok).toBe(false);
    expect(early.stateAdvanced).toBe(false);
    expect(session.receiverPrekeys.pool.local).toBe(pool);

    expect((await receive(session, first, root)).ok).toBe(true);
    // The retransmission pass reseals the missing cell: same nonce, same bytes.
    const resent = await sealer.seal(plaintexts[1], root, 1);
    expect(resent).toEqual(second);
    expect(await sealer.seal(plaintexts[0], root, 0)).toEqual(first);
    expect((await receive(session, resent, root)).ok).toBe(true);
    expect((await receive(session, third, root)).ok).toBe(true);
    expect(session.receiverPrekeys.pool.local).toBe(pool - 1);
    sealer.wipe();
  }, 60_000);

  test("after a new session with index 0 acknowledged, a recovery start and only the missing cells complete the original message", async () => {
    const { root, plaintexts, bindings } = await stageNamedMessage(3);
    const before = await authenticate(10);
    const old = await sealerFor(before, root, bindings);
    expect(
      (
        await receive(
          before,
          await old.sealer.seal(plaintexts[0], root, 0),
          root,
        )
      ).ok,
    ).toBe(true);
    old.sealer.wipe();
    before.destroy();

    // A fresh authenticated generation: new ratchet, new pools.
    const after = await authenticate(11);
    const fresh = await sealerFor(after, root, bindings);
    expect(fresh.step.pqContext!.epoch).toBeGreaterThan(0n);
    const missing = [1, 2].map((index) =>
      fresh.sealer.seal(plaintexts[index], root, index),
    );
    const [second, third] = await Promise.all(missing);
    expect(second[0]).toBe(FRAME_TYPE_CHUNK);
    const pool = after.receiverPrekeys.pool.local;
    // Without its start, a missing cell cannot open and consumes nothing.
    expect((await receive(after, second, root)).ok).toBe(false);
    expect(after.receiverPrekeys.pool.local).toBe(pool);

    const recovery = fresh.sealer.recoveryStart!();
    expect(recovery).not.toBeNull();
    expect(fresh.sealer.recoveryStart!()).toBeNull();
    await after.receiverPrekeys.accept(recovery!);

    // The same staged root: the original message identity and receipts.
    expect((await receive(after, second, root)).ok).toBe(true);
    expect((await receive(after, third, root)).ok).toBe(true);
    expect(after.receiverPrekeys.pool.local).toBe(pool - 1);
    fresh.sealer.wipe();
  }, 60_000);

  test("a reservation whose capsule never left is abandoned when its sealer is wiped", async () => {
    const session = await authenticate(13);
    const { root, plaintexts, bindings } = await stageNamedMessage(2);
    const pool = session.receiverPrekeys.pool.local;
    // Index 0 already acknowledged and nothing else to send: no capsule.
    const unused = await sealerFor(session, root, bindings);
    unused.sealer.wipe();
    // The abandon is sealed asynchronously, then carried.
    for (
      let i = 0;
      i < 50 && session.receiverPrekeys.pool.local === pool;
      i++
    ) {
      await new Promise((resolve) => setTimeout(resolve, 5));
      await session.flush();
    }
    expect(session.receiverPrekeys.pool.local).toBe(pool - 1);
    // A sealer whose first cell left keeps its reservation: the receiver
    // consumed it.
    const used = await sealerFor(session, root, bindings);
    expect(
      (
        await receive(
          session,
          await used.sealer.seal(plaintexts[0], root, 0),
          root,
        )
      ).ok,
    ).toBe(true);
    used.sealer.wipe();
    await new Promise((resolve) => setTimeout(resolve, 30));
    await session.flush();
    expect(session.receiverPrekeys.pool.local).toBe(pool - 2);
  }, 60_000);

  test("a context that only admits a cached key cannot open a fresh cell", async () => {
    const session = await authenticate(14);
    const { root, plaintexts, bindings } = await stageNamedMessage(1);
    const { step, sealer } = await sealerFor(session, root, bindings);
    const frame = await sealer.seal(plaintexts[0], root, 0);
    const result = decryptMessageChunk(
      session.receiver.ratchetState!,
      frame,
      new Map(),
      root,
      module,
      () => ({
        epoch: step.pqContext!.epoch,
        rootKey: new Uint8Array(32),
        binding: new Uint8Array(32),
        rootSuite: RATCHET_ROOT_SUITE_MLKEM1024,
        cachedOnly: true,
      }),
    );
    expect(result.ok).toBe(false);
    expect(result.stateAdvanced).toBe(false);
    sealer.wipe();
  }, 60_000);

  test("a sealer that sent index 0 has no recovery start, and a named key never seals without staging", async () => {
    const session = await authenticate(12);
    const { root, plaintexts, bindings } = await stageNamedMessage(1);
    const { step, sealer } = await sealerFor(session, root, bindings);
    await sealer.seal(plaintexts[0], root, 0);
    expect(sealer.recoveryStart!()).toBeNull();
    expect(() =>
      createMessageChunkSealer(
        step.messageKey,
        step.header,
        step.pqContext,
        module,
      ),
    ).toThrow("staging");
    // Index 0 with data in its capsule padding is refused before sealing.
    const crowded = plaintexts[0].slice();
    crowded[DECRYPTED_LEN - 1] = 1;
    const other = createMessageChunkSealer(
      step.messageKey,
      step.header,
      step.pqContext,
      module,
      new TransferCellBindings(1, root),
    );
    await expect(other.seal(crowded, root, 0)).rejects.toThrow(
      "capsule padding",
    );
    sealer.wipe();
    other.wipe();
  }, 60_000);
});
