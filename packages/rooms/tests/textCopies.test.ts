import "fake-indexeddb/auto";
import { describe, expect, spyOn, test } from "bun:test";
import { GroupReload } from "../src/groupReload";
import type { GroupIdentity } from "../src/groupSigningIdentity";
import { OFFLINE_TEXT_MS } from "../src/offlineText";
import type { TextBoard } from "../src/textBoard";
import { TextCleanup, VolunteerTexts } from "../src/textCopies";

const lifetime = { lifetimeMs: OFFLINE_TEXT_MS };
const bytes = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const vault = () =>
  GroupReload.create(
    {
      ed25519PublicKey: bytes(32),
      ed25519SecretKey: bytes(64),
      x25519PublicKey: bytes(32),
      x25519SecretKey: bytes(32),
      x25519CrossSignature: bytes(64),
    } as unknown as GroupIdentity,
    { expires: 0 } as RTCCertificate,
    lifetime,
  );
const board = (methods: Partial<TextBoard>): TextBoard => ({
  async post() {
    throw Error("Unexpected post");
  },
  async read() {
    throw Error("Unexpected read");
  },
  ...methods,
});
const queued = (storage: GroupReload) =>
  storage.list<{ body: ArrayBuffer }>("offline-key", "text-cleanup");
const copy = (commitment: Uint8Array<ArrayBuffer>) => {
  const cell = bytes(200);
  cell.set(commitment);
  return { cell, expires: Date.now() + OFFLINE_TEXT_MS };
};
const shared = async (cache: VolunteerTexts) => {
  const cells: Uint8Array<ArrayBuffer>[] = [];
  await cache.share(async ({ cell }) => {
    cells.push(cell);
  });
  return cells;
};

describe("offline delivery cleanup", () => {
  test("coalesces requests, retries missing replicas and expires undeliverable proofs", async () => {
    const storage = await vault();
    const controller = new AbortController();
    const first: string[] = [],
      second: string[] = [];
    let now = Date.now(),
      busy = true;
    const clock = spyOn(Date, "now").mockImplementation(() => now);
    const cleanup = new TextCleanup(
      [
        board({
          async ack(proof) {
            first.push(proof.toHex());
          },
        }),
        board({
          async ack(proof) {
            second.push(proof.toHex());
            if (busy) throw Error("Not stored here yet");
          },
        }),
      ],
      storage,
      controller.signal,
    );
    try {
      const proof = bytes(32),
        stale = bytes(32);
      await Promise.all([
        cleanup.queue(proof, now + 60_000),
        cleanup.queue(proof, now + 60_000),
        cleanup.queue(stale, now + 10_000),
      ]);
      await Promise.all([cleanup.flush(), cleanup.flush()]);
      expect(first).toEqual([proof.toHex(), stale.toHex()]);
      expect(second).toEqual(first);
      expect(await queued(storage)).toHaveLength(1);
      busy = false;
      now += 16_000;
      await cleanup.flush();
      expect(first).toHaveLength(2);
      expect(second).toEqual([...first, proof.toHex()]);
      expect(await queued(storage)).toHaveLength(0);
      await cleanup.queue(proof, now - 1);
      await expect(cleanup.queue(bytes(31), now + 1000)).rejects.toThrow(
        "proof",
      );
      await expect(
        cleanup.queue(bytes(32), now + 2 * OFFLINE_TEXT_MS),
      ).rejects.toThrow("proof");
      expect(first).toHaveLength(2);
    } finally {
      clock.mockRestore();
      controller.abort();
      storage.close();
    }
  });

  test("an encrypted proof survives a closed tab and disappears after a retried acknowledgement", async () => {
    const storage = await vault();
    const proof = bytes(32);
    const original = proof.slice();
    const controller = new AbortController();
    const pending = new TextCleanup(
      [
        board({
          async ack() {
            throw Error("offline");
          },
        }),
      ],
      storage,
      controller.signal,
    );
    await pending.queue(proof, Date.now() + OFFLINE_TEXT_MS);
    proof.fill(0);
    await pending.flush();
    const [wrapped] = await queued(storage);
    expect(new Uint8Array(wrapped.body).toHex()).not.toContain(
      original.toHex(),
    );
    const snapshot = storage.snapshot({})!;
    controller.abort();
    storage.close(true);

    const { vault: next } = await GroupReload.restore(snapshot, lifetime);
    const resumed = new AbortController();
    try {
      const sent: string[] = [];
      const cleanup = new TextCleanup(
        [
          board({
            async ack(value) {
              sent.push(value.toHex());
            },
          }),
        ],
        next,
        resumed.signal,
      );
      await cleanup.flush();
      await cleanup.flush();
      expect(sent).toEqual([original.toHex()]);
      expect(await queued(next)).toHaveLength(0);
    } finally {
      resumed.abort();
      next.close();
    }
  });

  test("a local clearance removes every matching copy, including replays, during sharing", async () => {
    const storage = await vault();
    const controller = new AbortController();
    const cache = new VolunteerTexts(storage, controller.signal);
    try {
      const commitment = bytes(32);
      const keep = copy(bytes(32)),
        gone = copy(commitment);
      await cache.keep(keep);
      await cache.keep(gone);
      await cache.keep(copy(commitment));
      const sent: string[] = [];
      await cache.share(async ({ cell }) => {
        sent.push(cell.toHex());
        await cache.clear(commitment);
      });
      expect(sent).toEqual([keep.cell.toHex()]);
      await cache.keep(gone);
      expect(await shared(cache)).toEqual([keep.cell]);
      expect(await storage.list("text-copy")).toEqual([keep]);
    } finally {
      controller.abort();
      storage.close();
    }
  });

  test("scans active caches by public cursor, coalesces polls and keeps copies on missing or unavailable boards", async () => {
    const storage = await vault();
    const controller = new AbortController();
    const cache = new VolunteerTexts(storage, controller.signal);
    const target = bytes(32),
      late = bytes(32),
      keep = copy(bytes(32)),
      gone = copy(target);
    const one: bigint[] = [],
      two: bigint[] = [];
    let disconnected = true;
    const boards = [
      board({
        async cleared(after) {
          one.push(after);
          return after === 0n ? [{ cursor: 23n, commitment: late }] : [];
        },
      }),
      board({
        async cleared(after) {
          two.push(after);
          if (disconnected) throw Error("offline");
          return after === 0n ? [{ cursor: 9n, commitment: target }] : [];
        },
      }),
    ];
    try {
      await cache.sync(boards);
      expect(one).toEqual([]);
      await cache.keep(gone);
      await cache.keep(keep);
      await Promise.all([cache.sync(boards), cache.sync(boards, true)]);
      await cache.sync(boards);
      expect(one).toEqual([0n, 23n]);
      expect(two).toEqual([0n]);
      await cache.keep(copy(late));
      expect(await shared(cache)).toEqual([gone.cell, keep.cell]);
      disconnected = false;
      await cache.sync(boards, true);
      expect(one).toEqual([0n, 23n, 23n]);
      expect(two).toEqual([0n, 0n, 9n]);
      expect(await shared(cache)).toEqual([keep.cell]);
      expect(await storage.list("text-copy")).toEqual([keep]);
    } finally {
      controller.abort();
      storage.close();
    }
  });

  test("retries after a failed local delete and reload", async () => {
    const storage = await vault();
    const controller = new AbortController();
    const commitment = bytes(32),
      afters: bigint[] = [];
    const boards = [
      board({
        async cleared(after) {
          afters.push(after);
          return after === 0n ? [{ cursor: 2n, commitment }] : [];
        },
      }),
    ];
    const drop = spyOn(storage, "drop").mockRejectedValueOnce(
      Error("write failed"),
    );
    try {
      const first = new VolunteerTexts(storage, controller.signal);
      await first.keep(copy(commitment));
      await expect(first.sync(boards)).rejects.toThrow("write failed");
      expect(await shared(first)).toEqual([]);
      expect(await storage.list("text-copy")).toHaveLength(1);
      const restored = new VolunteerTexts(storage, controller.signal);
      await restored.restore();
      await restored.sync(boards, true);
      expect(afters).toEqual([0n, 0n, 2n]);
      expect(await storage.list("text-copy")).toEqual([]);
      expect(await shared(restored)).toEqual([]);
    } finally {
      drop.mockRestore();
      controller.abort();
      storage.close();
    }
  });
});
