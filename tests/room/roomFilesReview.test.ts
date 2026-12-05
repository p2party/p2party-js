/**
 * Files in a room after the door review: keyed by (author, file id), with
 * bounded manifests and state, a linear have-list, and receipt tokens a
 * forwarder cannot alter (findings 7, 10, 12 and 13).
 */
import { wasmBinary } from "./support/environment";
import { afterEach, describe, expect, test } from "bun:test";
import {
  createGroupEnvelopes,
  type GroupContentKey,
  type GroupEnvelopes,
} from "../../src/session";
import { member, type Device } from "./support/rollingGroup";
import {
  prepareFile,
  merkleProof,
  packChunk,
  ROOM_CHUNK_BYTES,
  ROOM_FILE_MAX_BYTES,
  verifyFileManifest,
  type FileManifest,
} from "../../src/room/roomContent";
import {
  FileReceiver,
  FileSender,
  FILES_IN_FLIGHT_PER_AUTHOR,
} from "../../src/room/roomFiles";
import { rollingBytes } from "../../src/room/rollingGroupKeys";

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
function receiver(recipient: Device, sent: Sent[], delivered: unknown[][]) {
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
