/**
 * Files in a room after the door review: keyed by (author, file id), with
 * bounded manifests and state, a linear have-list, and receipt tokens a
 * forwarder cannot alter (findings 7, 10, 12 and 13). After the second door
 * review (M2): no chunk far ahead of those received, and no incomplete file
 * kept forever. tests/browser/roomFiles.browser.mjs checks the same in the
 * origin-private file system.
 */
import { wasmBinary } from "./support/environment";
import { afterEach, describe, expect, test } from "bun:test";
import {
  createGroupEnvelopes,
  type GroupContentKey,
  type GroupEnvelopes,
} from "../src/groupEnvelopes";
import { member, type Device } from "./support/rollingGroup";
import {
  prepareFile,
  merkleProof,
  packChunk,
  ROOM_CHUNK_BYTES,
  ROOM_FILE_MAX_BYTES,
  verifyFileManifest,
  type FileManifest,
} from "../src/roomContent";
import {
  FileReceiver,
  FileSender,
  FILE_WINDOW,
  FILES_IN_FLIGHT_PER_AUTHOR,
  fileStoreId,
  type FileReceiverHost,
  type FileStorage,
} from "../src/roomFiles";
import { deferred } from "../src/volunteerChannels";
import { rollingBytes } from "../src/rollingGroupKeys";

const anchor = "a".repeat(128);
const random = (n: number) =>
  crypto.getRandomValues(new Uint8Array(new ArrayBuffer(n)));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const opened: GroupEnvelopes[] = [];
afterEach(() => {
  for (const e of opened.splice(0)) e.destroy();
});

/** Two envelope endpoints: `from` seals for `to` alone. */
async function pair() {
  const policy = random(64);
  const make = async () => {
    const self = random(64);
    const envelopes = await createGroupEnvelopes(
      {
        groupAnchor: Buffer.from(anchor, "hex"),
        policyDigest: policy,
        self,
        sign: async () => Uint8Array.of(0),
      },
      { wasmBinary },
    );
    opened.push(envelopes);
    return { self, envelopes };
  };
  const [from, to] = [await make(), await make()];
  await from.envelopes.acceptAdvert(
    to.self,
    (await to.envelopes.advertise(from.self, 7))!,
    async () => true,
  );
  return async () => {
    const id = random(64);
    const { key, capsules } = await from.envelopes.sealKey(id, [to.self]);
    const opened = await to.envelopes.openKey(
      from.self,
      id,
      capsules.get(hex(to.self))!,
    );
    return { sealer: key, opener: opened, envelope: hex(id) };
  };
}

type Sent = { to: string; frame: Record<string, unknown> & { kind: string } };
function receiver(
  recipient: Device,
  sent: Sent[],
  delivered: unknown[][],
  more: Partial<FileReceiverHost> = {},
) {
  return new FileReceiver({
    self: recipient.card.identity,
    anchor: () => anchor,
    signer: recipient.signer,
    send: async (to, frame) => {
      sent.push({ to, frame });
    },
    authorOf: async () => true,
    deliver: (author, progress, id) => {
      delivered.push([author, progress.file ? "file" : "progress", id]);
    },
    ...more,
  });
}
async function manifestOf(author: Device, bytes: Uint8Array<ArrayBuffer>) {
  return prepareFile(
    new File([bytes], "f.bin"),
    { anchor, head: "b".repeat(128), epoch: 1, author: author.card.identity },
    author.signer,
  );
}
const utf8 = new TextEncoder();
/** The room's reload store, in memory: `store` holds each value by `key`. */
function memoryStorage() {
  const store = new Map<string, unknown>();
  const key = (path: (string | number)[]) => JSON.stringify(path);
  const storage: FileStorage = {
    putAll: async (entries) => {
      for (const [path, value] of structuredClone(entries))
        store.set(key(path), value);
    },
    fileChunkIds: async () => [
      ...new Set(
        [...store.keys()]
          .map((k) => JSON.parse(k) as [string, string])
          .filter(([kind]) => kind === "file-chunk")
          .map(([, id]) => id),
      ),
    ],
    put: async (path, value) => {
      store.set(key(path), structuredClone(value));
    },
    get: async <T>(path: (string | number)[]) =>
      structuredClone(store.get(key(path))) as T | undefined,
    list: async <T>(...path: string[]) =>
      [...store]
        .filter(([k]) => k.startsWith(key(path).slice(0, -1)))
        .map(([, v]) => v as T),
    drop: async (...path) => {
      for (const k of [...store.keys()])
        if (k.startsWith(key(path).slice(0, -1))) store.delete(k);
    },
  };
  return { store, key, storage };
}
type Sealing = Awaited<ReturnType<Awaited<ReturnType<typeof pair>>>>;
/** `author`'s manifest, sealed to the receiver under `one`. */
async function sendManifest(
  to: FileReceiver,
  author: Device,
  one: Sealing,
  manifest: FileManifest,
) {
  return to.manifest(
    author.card.identity,
    one.envelope,
    one.opener,
    await one.opener.open(
      0,
      await one.sealer.seal(0, utf8.encode(JSON.stringify(manifest))),
    ),
  );
}
/** Chunk `i` of `bytes` with its Merkle path, as a chunk record holds it. */
const piece = (bytes: Uint8Array, levels: Uint8Array[][], i: number) =>
  packChunk(
    merkleProof(levels, i),
    bytes.subarray(i * ROOM_CHUNK_BYTES, (i + 1) * ROOM_CHUNK_BYTES),
  );

describe("finding 7: files keyed by author and file id", () => {
  test("a member that reuses another's file id takes neither its attribution nor its receipt", async () => {
    const [alice, mallory, bob] = await Promise.all([
      member("Alice"),
      member("Mallory"),
      member("Bob"),
    ]);
    const bytes = random(1000);
    const real = await manifestOf(alice, bytes);
    // Mallory received Alice's manifest, so it knows the id, salt and root:
    // it signs the same file as its own and sends it to Bob first.
    const { signature: _, ...fields } = real.manifest;
    const copied = {
      ...fields,
      author: mallory.card.identity,
    };
    const forged: FileManifest = {
      ...copied,
      signature: await mallory.signer.sign(
        rollingBytes("file-manifest", [
          copied.v,
          copied.anchor,
          copied.head,
          copied.epoch,
          copied.author,
          copied.file,
          copied.name,
          copied.type,
          copied.size,
          copied.chunk,
          copied.chunks,
          copied.salt,
          copied.root,
        ]),
      ),
    };
    expect((await verifyFileManifest(forged, anchor)).author).toBe(
      mallory.card.identity,
    );
    const sent: Sent[] = [];
    const delivered: unknown[][] = [];
    const bob_ = receiver(bob, sent, delivered);
    const seal = await pair();
    const fromMallory = await seal();
    await bob_.manifest(
      mallory.card.identity,
      fromMallory.envelope,
      fromMallory.opener,
      await fromMallory.opener.open(
        0,
        await fromMallory.sealer.seal(0, utf8.encode(JSON.stringify(forged))),
      ),
    );
    // Alice's own manifest and chunk still go to Alice's file.
    const fromAlice = await seal();
    await bob_.manifest(
      alice.card.identity,
      fromAlice.envelope,
      fromAlice.opener,
      await fromAlice.opener.open(
        0,
        await fromAlice.sealer.seal(
          0,
          utf8.encode(JSON.stringify(real.manifest)),
        ),
      ),
    );
    await bob_.chunk(
      alice.card.identity,
      fromAlice.envelope,
      0,
      await fromAlice.sealer.seal(
        1,
        packChunk(merkleProof(real.levels, 0), bytes),
      ),
    );
    const done = delivered.filter((d) => d[1] === "file");
    expect(done).toEqual([[alice.card.identity, "file", real.manifest.file]]);
    const receipts = sent.filter((s) => s.frame.kind === "group-file-receipt");
    expect(receipts.map((r) => r.to)).toEqual([alice.card.identity]);
  });
});

describe("finding 10: manifests and received state are bounded", () => {
  test("a manifest above 64 GiB is refused before anything is allocated", async () => {
    const author = await member("Author");
    const { manifest } = await manifestOf(author, random(10));
    const size = ROOM_FILE_MAX_BYTES + 1;
    const huge = {
      ...manifest,
      size,
      chunks: Math.ceil(size / ROOM_CHUNK_BYTES),
    };
    await expect(verifyFileManifest(huge, anchor)).rejects.toThrow(
      "Invalid file manifest",
    );
    await expect(
      verifyFileManifest(
        { ...manifest, size: Number.MAX_SAFE_INTEGER, chunks: 2 ** 40 },
        anchor,
      ),
    ).rejects.toThrow("Invalid file manifest");
  });

  test("one author has at most a few files arriving at once", async () => {
    const [author, bob] = await Promise.all([member("Author"), member("Bob")]);
    const sent: Sent[] = [];
    const bob_ = receiver(bob, sent, []);
    const seal = await pair();
    const results: boolean[] = [];
    for (let i = 0; i <= FILES_IN_FLIGHT_PER_AUTHOR; i++) {
      const { manifest } = await manifestOf(
        author,
        random(ROOM_CHUNK_BYTES * 2),
      );
      const one = await seal();
      results.push(
        await bob_
          .manifest(
            author.card.identity,
            one.envelope,
            one.opener,
            await one.opener.open(
              0,
              await one.sealer.seal(0, utf8.encode(JSON.stringify(manifest))),
            ),
          )
          .then(() => true)
          .catch(() => false),
      );
    }
    expect(results).toEqual([
      ...Array<boolean>(FILES_IN_FLIGHT_PER_AUTHOR).fill(true),
      false,
    ]);
  });
});

describe("finding 12: the sender's have-list is linear", () => {
  test("a have-list of a 64 GiB file is read in well under a second", async () => {
    const author = await member("Author");
    const { manifest } = await manifestOf(author, random(10));
    const chunks = Math.ceil(ROOM_FILE_MAX_BYTES / ROOM_CHUNK_BYTES);
    const big = { ...manifest, size: ROOM_FILE_MAX_BYTES, chunks };
    const seal = await pair();
    const one = await seal();
    const sender = new FileSender(
      {
        self: author.card.identity,
        sealFor: async () => ({
          key: one.sealer,
          envelope: one.envelope,
          capsule: new Uint8Array(1),
          digest: "d".repeat(128),
        }),
        sendSealed: async () => {},
        reachable: () => true,
        seated: () => true,
        member: () => true,
        verifyReceipt: async () => false,
        wake: () => new Promise(() => {}),
        waiting: () => {},
      },
      big,
      new Blob([]),
      [[new Uint8Array(64)]],
      ["recipient"],
    );
    // Prime the recipient's key, as the first step of a run would.
    const run = new AbortController();
    void sender.run(run.signal, () => {}).catch(() => {});
    await Bun.sleep(50);
    // Every odd chunk missing: half a million ranges would be too many, so
    // the recipient sends the largest list a have-record allows.
    const missing: [number, number][] = [];
    for (let i = 0; i < 4096; i++) missing.push([i * 200, i * 200 + 100]);
    missing.push([chunks - 10, chunks]);
    missing.splice(4096);
    const token = hex(
      await one.opener.receipt(
        utf8.encode(
          JSON.stringify([
            "p2party/one-room/file",
            "have",
            one.envelope,
            missing,
          ]),
        ),
      ),
    );
    const started = performance.now();
    await sender.have("recipient", one.envelope, missing, token);
    expect(performance.now() - started).toBeLessThan(1000);
    run.abort();
    sender.close();
  });
});

test("a slow recipient does not hold up the file manifest for another recipient", async () => {
  const author = await member("Author");
  const first = await pair(),
    second = await pair();
  const [firstKey, secondKey] = await Promise.all([first(), second()]);
  const content = random(1000);
  const { manifest, levels } = await manifestOf(author, content);
  const firstStarted = deferred<void>(),
    releaseFirst = deferred<void>(),
    secondSent = deferred<void>();
  const sender = new FileSender(
    {
      self: author.card.identity,
      sealFor: async (to) => {
        const one = to === "slow" ? firstKey : secondKey;
        return {
          key: one.sealer,
          envelope: one.envelope,
          capsule: Uint8Array.of(1),
          digest: to,
        };
      },
      sendSealed: async (to, header) => {
        if (header.kind !== "group-file") return;
        if (to === "slow") {
          firstStarted.resolve();
          await releaseFirst.promise;
        } else secondSent.resolve();
      },
      reachable: () => true,
      seated: () => true,
      member: () => true,
      verifyReceipt: async () => false,
      wake: () => new Promise(() => {}),
      waiting: () => {},
    },
    manifest,
    new Blob([content]),
    levels,
    ["slow", "fast"],
  );
  const controller = new AbortController();
  const run = sender.run(controller.signal, () => {});
  try {
    await firstStarted.promise;
    await Promise.race([
      secondSent.promise,
      Bun.sleep(250).then(() => {
        throw new Error(
          "The fast recipient was blocked by the slow recipient.",
        );
      }),
    ]);
  } finally {
    releaseFirst.resolve();
    controller.abort();
    sender.close();
    await run.catch(() => {});
  }
});

test("chunk ACKs merge only pending indices, including reorders and repeats", async () => {
  const [author, bob] = await Promise.all([member("Author"), member("Bob")]);
  const bytes = new Uint8Array(ROOM_CHUNK_BYTES * 12);
  const { manifest, levels } = await manifestOf(author, bytes);
  const sent: Sent[] = [];
  const recipient = receiver(bob, sent, []);
  const one = await (await pair())();
  await sendManifest(recipient, author, one, manifest);
  const chunks = await Promise.all(
    Array.from({ length: manifest.chunks }, (_, i) =>
      one.sealer.seal(i + 1, piece(bytes, levels, i)),
    ),
  );
  // The repeated 3 still counts towards the batch. Filling the gap at 0
  // and completing the file both flush a short batch.
  for (const i of [11, 3, 2, 3, 1, 0, 4, 5, 6, 7, 8, 9, 10])
    await recipient.chunk(author.card.identity, one.envelope, i, chunks[i]);
  const acks = sent.filter(({ frame }) => frame.kind === "group-file-ack");
  expect(acks.map(({ frame }) => frame.got)).toEqual([
    [
      [2, 4],
      [11, 12],
    ],
    [[0, 2]],
    [[4, 8]],
    [[8, 11]],
  ]);
  for (const { frame } of acks) {
    const data = ["p2party/one-room/file", "ack", one.envelope, frame.got];
    expect(frame.token).toBe(
      hex(await one.sealer.receipt(utf8.encode(JSON.stringify(data)))),
    );
  }
});

describe("finding 13: receipt tokens", () => {
  test("an ack or have whose token a forwarder altered changes nothing", async () => {
    const author = await member("Author");
    const content = random(ROOM_CHUNK_BYTES * 3);
    const { manifest, levels } = await manifestOf(author, content);
    const seal = await pair();
    const one = await seal();
    const sent: number[] = [];
    let confirmed = 0;
    const sender = new FileSender(
      {
        self: author.card.identity,
        sealFor: async () => ({
          key: one.sealer,
          envelope: one.envelope,
          capsule: new Uint8Array(1),
          digest: "d".repeat(128),
        }),
        sendSealed: async (_to, header) => {
          sent.push(header.index);
        },
        reachable: () => true,
        seated: () => true,
        member: () => true,
        verifyReceipt: async () => false,
        wake: (signal) =>
          new Promise((resolve) => {
            const timer = setTimeout(resolve, 10);
            signal.addEventListener("abort", () => clearTimeout(timer));
          }),
        waiting: () => {},
      },
      manifest,
      new Blob([content]),
      levels,
      ["recipient"],
    );
    const run = new AbortController();
    void sender
      .run(run.signal, (bytes) => {
        confirmed = bytes;
      })
      .catch(() => {});
    await Bun.sleep(30);
    const tokenOf = async (kind: string, value: unknown) =>
      hex(
        await one.opener.receipt(
          utf8.encode(
            JSON.stringify([
              "p2party/one-room/file",
              kind,
              one.envelope,
              value,
            ]),
          ),
        ),
      );
    const flip = (token: string) =>
      (token[0] === "0" ? "1" : "0") + token.slice(1);
    const missing = [[0, 3]];
    // An altered have-list token: the sender does not start sending.
    await sender.have(
      "recipient",
      one.envelope,
      missing,
      flip(await tokenOf("have", missing)),
    );
    await Bun.sleep(30);
    expect(sent.filter((i) => i > 0)).toEqual([]);
    await sender.have(
      "recipient",
      one.envelope,
      missing,
      await tokenOf("have", missing),
    );
    await Bun.sleep(40);
    expect(sent.filter((i) => i > 0).sort()).toEqual([1, 2, 3]);
    // An altered ack counts no chunk as delivered.
    const got = [[0, 3]];
    await sender.ack(
      "recipient",
      one.envelope,
      got,
      flip(await tokenOf("ack", got)),
    );
    await Bun.sleep(30);
    expect(confirmed).toBe(0);
    await sender.ack("recipient", one.envelope, got, await tokenOf("ack", got));
    await Bun.sleep(30);
    expect(confirmed).toBe(content.length);
    run.abort();
    sender.close();
  });
});

export type { GroupContentKey };

describe("finding 13: a recipient that reloads resumes from its store", () => {
  test.each(["same tab", "reload"])(
    "failed handoff is offered again (%s), then only the receipt is replayed",
    async (mode) => {
      const [author, bob] = await Promise.all([
        member("Author"),
        member("Bob"),
      ]);
      const bytes = random(32);
      const { manifest, levels } = await manifestOf(author, bytes);
      const { store, storage } = memoryStorage();
      const sent: Sent[] = [];
      const offers: string[] = [];
      const open = () =>
        receiver(bob, sent, [], {
          storage,
          deliver: async (_, progress, id) => {
            if (!progress.file) return;
            offers.push(id);
            expect(new Uint8Array(await progress.file.arrayBuffer())).toEqual(
              bytes,
            );
            if (offers.length === 1) throw Error("save rejected");
          },
        });
      const before = open(),
        seal = await pair(),
        first = await seal();
      await sendManifest(before, author, first, manifest);
      await expect(
        before.chunk(
          author.card.identity,
          first.envelope,
          0,
          await first.sealer.seal(1, piece(bytes, levels, 0)),
        ),
      ).rejects.toThrow("save rejected");
      const receipts = () =>
        sent.filter((s) => s.frame.kind === "group-file-receipt");
      expect(receipts()).toHaveLength(0);
      expect([...store.keys()].some((k) => k.includes("file-chunk"))).toBe(
        true,
      );
      const after = mode === "reload" ? open() : before;
      await Promise.all(
        [await seal(), await seal()].map((key) =>
          sendManifest(after, author, key, manifest),
        ),
      );
      await sendManifest(open(), author, await seal(), manifest);
      expect(offers).toEqual([manifest.file, manifest.file]);
      expect(receipts()).toHaveLength(3);
      expect(new Set(receipts().map((s) => s.frame.signature)).size).toBe(1);
      expect([...store.keys()].some((k) => k.includes("file-chunk"))).toBe(
        false,
      );
    },
  );

  test("interruption inside handoff leaves a verified file, not a receipt", async () => {
    const [author, bob] = await Promise.all([member("Author"), member("Bob")]);
    const bytes = random(40);
    const { manifest, levels } = await manifestOf(author, bytes);
    const before = memoryStorage(),
      after = memoryStorage();
    const seal = await pair(),
      first = await seal();
    const live = receiver(bob, [], [], {
      storage: before.storage,
      deliver: (_, progress) => {
        if (progress.file)
          for (const [k, v] of before.store)
            after.store.set(k, structuredClone(v));
      },
    });
    await sendManifest(live, author, first, manifest);
    await live.chunk(
      author.card.identity,
      first.envelope,
      0,
      await first.sealer.seal(1, piece(bytes, levels, 0)),
    );
    const delivered: unknown[][] = [],
      sent: Sent[] = [];
    await sendManifest(
      receiver(bob, sent, delivered, { storage: after.storage }),
      author,
      await seal(),
      manifest,
    );
    expect(delivered).toEqual([[author.card.identity, "file", manifest.file]]);
    expect(sent.map((s) => s.frame.kind)).toEqual(["group-file-receipt"]);
  });
  test.each([true, false])(
    "after a reload (flushed: %s) it asks only for the chunks it misses, and completes",
    async (flush) => {
      const [author, bob] = await Promise.all([
        member("Author"),
        member("Bob"),
      ]);
      const bytes = random(ROOM_CHUNK_BYTES * 4 + 100);
      const { manifest, levels } = await manifestOf(author, bytes);
      // The room's reload store, shared across the "reload".
      const { store, storage } = memoryStorage();
      const sent: Sent[] = [];
      const delivered: unknown[][] = [];
      const open = () => receiver(bob, sent, delivered, { storage });
      const seal = await pair();
      const first = await seal();
      const before = open();
      await sendManifest(before, author, first, manifest);
      for (const i of [0, 2])
        await before.chunk(
          author.card.identity,
          first.envelope,
          i,
          await first.sealer.seal(i + 1, piece(bytes, levels, i)),
        );
      // The page reloads: a new receiver over the same store, a fresh key.
      if (flush) await before.flush();
      sent.length = 0;
      const second = await seal();
      const after = open();
      await sendManifest(after, author, second, manifest);
      const have = sent.find((s) => s.frame.kind === "group-file-have")!;
      expect(have.frame.missing).toEqual([
        [1, 2],
        [3, 5],
      ]);
      for (const i of [1, 3, 4])
        await after.chunk(
          author.card.identity,
          second.envelope,
          i,
          await second.sealer.seal(i + 1, piece(bytes, levels, i)),
        );
      expect(delivered.filter((d) => d[1] === "file")).toEqual([
        [author.card.identity, "file", manifest.file],
      ]);
      // Handed over: the stored chunks are gone, a receipt record stays.
      expect([...store.keys()].some((k) => k.includes("file-chunk"))).toBe(
        false,
      );
      expect(
        sent.filter((s) => s.frame.kind === "group-file-receipt").length,
      ).toBe(1);
    },
  );
});

describe("M2: no chunk far ahead of those received", () => {
  const reach = 2 * FILE_WINDOW;

  test("a chunk two windows past the first one missing is refused and not stored", async () => {
    const [author, bob] = await Promise.all([member("Author"), member("Bob")]);
    const bytes = random(ROOM_CHUNK_BYTES * (reach + 4));
    const { manifest, levels } = await manifestOf(author, bytes);
    const { store, key, storage } = memoryStorage();
    const bob_ = receiver(bob, [], [], { storage });
    const one = await (await pair())();
    await sendManifest(bob_, author, one, manifest);
    const sealed = async (i: number) =>
      one.sealer.seal(i + 1, piece(bytes, levels, i));
    // Validly sealed and on the author's root, but past what Bob holds.
    await expect(
      bob_.chunk(
        author.card.identity,
        one.envelope,
        reach,
        await sealed(reach),
      ),
    ).rejects.toThrow("too far ahead");
    // The last one within reach is taken.
    await bob_.chunk(
      author.card.identity,
      one.envelope,
      reach - 1,
      await sealed(reach - 1),
    );
    const id = await fileStoreId(author.card.identity, manifest.file);
    expect([...store.keys()].filter((k) => k.includes("file-chunk"))).toEqual([
      key(["file-chunk", id, reach - 1]),
    ]);
  });

  test("a sender stays within reach after a lost chunk and retries a lost final receipt", async () => {
    const [author, bob] = await Promise.all([member("Author"), member("Bob")]);
    const bytes = random(ROOM_CHUNK_BYTES * 3 * reach + 100);
    const { manifest, levels } = await manifestOf(author, bytes);
    const one = await (await pair())();
    const lost = 2;
    const sent: number[] = [];
    let receipts = 0,
      dropped = false,
      refused = 0,
      file: File | undefined;
    const holder: { sender?: FileSender } = {};
    const bob_ = receiver(bob, [], [], {
      send: async (_to, f) => {
        queueMicrotask(() => {
          const sender = holder.sender!;
          if (f.kind === "group-file-have")
            void sender.have(bob.card.identity, f.envelope, f.missing, f.token);
          else if (f.kind === "group-file-ack")
            void sender.ack(bob.card.identity, f.envelope, f.got, f.token);
          else if (++receipts > 1)
            void sender.receipt(bob.card.identity, f.signature);
        });
      },
      deliver: (_author, progress) => {
        file = progress.file ?? file;
      },
    });
    const sender = (holder.sender = new FileSender(
      {
        self: author.card.identity,
        sealFor: async () => ({
          key: one.sealer,
          envelope: one.envelope,
          capsule: new Uint8Array(1),
          digest: "d".repeat(128),
        }),
        sendSealed: async (_to, header, part) => {
          if (header.kind === "group-file") {
            const plain = await one.opener.open(0, part.body);
            queueMicrotask(() => {
              bob_
                .manifest(
                  author.card.identity,
                  part.envelope,
                  one.opener,
                  plain,
                )
                .catch(() => {});
            });
            return;
          }
          const index = header.index - 1;
          sent.push(index);
          // Chunk `lost` is lost on the way, the first time.
          if (index === lost && !dropped) {
            dropped = true;
            return;
          }
          queueMicrotask(() => {
            bob_
              .chunk(author.card.identity, part.envelope, index, part.body)
              .catch(() => refused++);
          });
        },
        reachable: () => true,
        seated: () => true,
        member: () => true,
        verifyReceipt: async () => true,
        wake: (signal) =>
          new Promise((resolve) => {
            const timer = setTimeout(resolve, 10);
            signal.addEventListener("abort", () => clearTimeout(timer));
          }),
        waiting: () => {},
      },
      manifest,
      new Blob([bytes]),
      levels,
      [bob.card.identity],
    ));
    const run = sender.run(AbortSignal.timeout(4000), () => {});
    const now = Date.now;
    try {
      // The sender goes as far as the bound and waits there for the chunk.
      for (let i = 0; i < 100 && Math.max(...sent) < lost + reach - 1; i++)
        await Bun.sleep(20);
      await Bun.sleep(300);
      expect(Math.max(...sent)).toBe(lost + reach - 1);
      expect(file).toBeUndefined();
      expect(refused).toBe(0);
      // Past the sender's 15 s chunk retry: the lost chunk goes again. No
      // second retry comes within this test: the recipient acknowledges the
      // gap it fills at once.
      Date.now = () => now() + 16_000 + (receipts ? 6_000 : 0);
      await run;
    } finally {
      Date.now = now;
      sender.close();
    }
    expect(refused).toBe(0);
    expect(receipts).toBeGreaterThanOrEqual(2);
    expect(new Uint8Array(await file!.arrayBuffer())).toEqual(bytes);
  });
});

describe("M2: an incomplete file is not kept forever", () => {
  test("one not written to for a day is dropped at start with its chunks; a fresh one is kept", async () => {
    const [author, bob] = await Promise.all([member("Author"), member("Bob")]);
    const { store, key, storage } = memoryStorage();
    const before = receiver(bob, [], [], { storage });
    const seal = await pair();
    const ids: string[] = [];
    for (let n = 0; n < 2; n++) {
      const bytes = random(ROOM_CHUNK_BYTES * 3);
      const { manifest, levels } = await manifestOf(author, bytes);
      const one = await seal();
      await sendManifest(before, author, one, manifest);
      await before.chunk(
        author.card.identity,
        one.envelope,
        0,
        await one.sealer.seal(1, piece(bytes, levels, 0)),
      );
      ids.push(await fileStoreId(author.card.identity, manifest.file));
    }
    await before.flush();
    const [stale, fresh] = ids;
    store.set(key(["file-chunk", "legacy-orphan", 0]), new Uint8Array(1));
    // The first was last written to 25 hours ago.
    const record = store.get(key(["file-in", stale])) as { at: number };
    record.at = Date.now() - 25 * 60 * 60_000;
    const kept = await new Promise<ReadonlySet<string>>((resolve) => {
      receiver(bob, [], [], {
        storage,
        clean: async (keep) => resolve(keep),
      });
    });
    expect([...kept]).toEqual([fresh]);
    expect(store.has(key(["file-chunk", "legacy-orphan", 0]))).toBe(false);
    expect([...store.keys()].filter((k) => k.includes(stale))).toEqual([]);
    expect([...store.keys()].filter((k) => k.includes(fresh)).sort()).toEqual(
      [key(["file-chunk", fresh, 0]), key(["file-in", fresh])].sort(),
    );
  });
});

test("a room's close makes what arrived of its files durable", async () => {
  // The receiver commits on its own only every 8 MiB or so; closing the
  // room commits the rest (tests/browser/roomFiles.browser.mjs, `closed`).
  const transport = await Bun.file(
    new URL("../src/dynamicGroupTransport.ts", import.meta.url),
  ).text();
  const close = transport.slice(
    transport.indexOf("\n  function close() {"),
    transport.indexOf("\n  }\n", transport.indexOf("\n  function close() {")),
  );
  expect(close).toContain("void fileReceiver.flush()");
});
