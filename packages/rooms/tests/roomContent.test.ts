import { wasmBinary } from "./support/environment";
import { afterEach, describe, expect, test } from "bun:test";
import {
  createGroupEnvelopes,
  type GroupContentKey,
  type GroupEnvelopes,
} from "../src/groupEnvelopes";
import { member } from "./support/rollingGroup";
import {
  merkleProof,
  packChunk,
  prepareFile,
  ROOM_CHUNK_BYTES,
  verifyChunk,
  verifyFileManifest,
  type FileManifest,
  type SealedPart,
} from "../src/roomContent";
import { FileReceiver, FileSender, RoomFileSeeds } from "../src/roomFiles";
import { verifyRollingSignature } from "../src/rollingGroupKeys";
import { fileReceiptBytes } from "../src/roomContent";

const anchor = "a".repeat(128);
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const opened: GroupEnvelopes[] = [];
afterEach(() => {
  for (const e of opened.splice(0)) e.destroy();
});

/** Members with real envelopes, each stocked with the others' prekeys. */
async function members(names: string[]) {
  const policy = random(64);
  const list = await Promise.all(
    names.map(async (name) => {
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
      return { name, self, envelopes };
    }),
  );
  for (const a of list)
    for (const b of list)
      if (a !== b) {
        const advert = await b.envelopes.advertise(a.self, 7);
        await a.envelopes.acceptAdvert(b.self, advert!, async () => true);
      }
  const by = Object.fromEntries(list.map((m) => [m.name, m]));
  /** Seal a fresh key for one recipient alone. */
  const seal = async (from: string, to: string) => {
    const id = random(64);
    const { key, capsules } = await by[from].envelopes.sealKey(id, [
      by[to].self,
    ]);
    return { key, id, capsule: capsules.get(hex(by[to].self))! };
  };
  const open = (
    who: string,
    from: string,
    id: Uint8Array,
    capsule: Uint8Array,
  ) => by[who].envelopes.openKey(by[from].self, id, capsule);
  return { by, seal, open };
}

describe("one reader per ciphertext", () => {
  test("a text sealed for B opens for B alone; C's keys open nothing of it", async () => {
    const { seal, open } = await members(["A", "B", "C"]);
    const forB = await seal("A", "B");
    const forC = await seal("A", "C");
    const text = new TextEncoder().encode("hello room");
    const bodyB = await forB.key.seal(0, text);
    const bodyC = await forC.key.seal(0, text);
    // Each body is its own ciphertext.
    expect(hex(bodyB)).not.toBe(hex(bodyC));
    const keyB = await open("B", "A", forB.id, forB.capsule);
    expect(new TextDecoder().decode(await keyB.open(0, bodyB))).toBe(
      "hello room",
    );
    // C cannot open B's capsule, and its own key opens no byte of B's body.
    await expect(open("C", "A", forB.id, forB.capsule)).rejects.toThrow();
    const keyC = await open("C", "A", forC.id, forC.capsule);
    await expect(keyC.open(0, bodyB)).rejects.toThrow();
    // A recipient's key cannot seal: it cannot forge another body.
    await expect(keyB.seal(0, text)).rejects.toThrow();
  });

  test("a file chunk sealed for B cannot be opened with C's keys, nor by the forwarder", async () => {
    const { seal, open } = await members(["A", "B", "C", "H"]);
    const author = await member("Author");
    const file = new File([random(2 * ROOM_CHUNK_BYTES + 100)], "f.bin");
    const { manifest, levels } = await prepareFile(
      file,
      { anchor, head: "b".repeat(128), epoch: 3, author: author.card.identity },
      author.signer,
    );
    expect(manifest.chunks).toBe(3);
    const chunk = new Uint8Array(
      await file.slice(0, ROOM_CHUNK_BYTES).arrayBuffer(),
    );
    const plain = packChunk(merkleProof(levels, 0), chunk);
    const forB = await seal("A", "B");
    const forC = await seal("A", "C");
    const toB = await forB.key.seal(1, plain);
    const toC = await forC.key.seal(1, plain);
    expect(hex(toB)).not.toBe(hex(toC));
    const keyC = await open("C", "A", forC.id, forC.capsule);
    await expect(keyC.open(1, toB)).rejects.toThrow();
    // H forwards both records and holds no capsule of either.
    await expect(open("H", "A", forB.id, forB.capsule)).rejects.toThrow();
    await expect(open("H", "A", forC.id, forC.capsule)).rejects.toThrow();
    // B checks the chunk against the author's signed root.
    const keyB = await open("B", "A", forB.id, forB.capsule);
    const checked = await verifyChunk(manifest, 0, await keyB.open(1, toB));
    expect(hex(checked)).toBe(hex(chunk));
  });

  test("a chunk a passing member alters fails the author's signed root", async () => {
    const { seal, open } = await members(["A", "M", "B"]);
    const author = await member("Author");
    const file = new File([random(ROOM_CHUNK_BYTES + 7)], "f.bin");
    const { manifest, levels } = await prepareFile(
      file,
      { anchor, head: "b".repeat(128), epoch: 1, author: author.card.identity },
      author.signer,
    );
    await verifyFileManifest(JSON.parse(JSON.stringify(manifest)), anchor);
    // A tampered manifest fails its signature.
    await expect(
      verifyFileManifest({ ...manifest, size: manifest.size + 1 }, anchor),
    ).rejects.toThrow();
    const chunk = new Uint8Array(
      await file.slice(ROOM_CHUNK_BYTES).arrayBuffer(),
    );
    // M holds the chunk, alters it and seals it for B under its own key.
    const altered = Uint8Array.from(chunk);
    altered[0] ^= 1;
    const fromM = await seal("M", "B");
    const sealed = await fromM.key.seal(
      2,
      packChunk(merkleProof(levels, 1), altered),
    );
    const key = await open("B", "M", fromM.id, fromM.capsule);
    await expect(
      verifyChunk(manifest, 1, await key.open(2, sealed)),
    ).rejects.toThrow();
    // The genuine chunk re-sealed by M is accepted: the swarm's path.
    const genuine = await fromM.key.seal(
      3,
      packChunk(merkleProof(levels, 1), chunk),
    );
    expect(
      hex(await verifyChunk(manifest, 1, await key.open(3, genuine))),
    ).toBe(hex(chunk));
  });
});

describe("files between a sender and its recipients", () => {
  /** A sender and two recipients joined in memory. */
  async function transfer(size: number, haveAlready = 0, swarm = false) {
    const { by, seal, open } = await members(["A", "B", "C"]);
    const author = await member("Author");
    const recipients = [await member("B"), await member("C")];
    const ids = {
      A: author.card.identity,
      B: recipients[0].card.identity,
      C: recipients[1].card.identity,
    };
    const digest = (id: string) => (id === ids.B ? by.B.self : by.C.self);
    const name = (id: string) => (id === ids.B ? "B" : "C");
    const file = new File([random(size)], "big.bin");
    const { manifest, levels } = await prepareFile(
      file,
      { anchor, head: "b".repeat(128), epoch: 1, author: ids.A },
      author.signer,
    );
    const chunksSent = { B: 0, C: 0 };
    const delivered: Record<string, File> = {};
    const holder: { sender?: FileSender } = {};
    const keys = new Map<string, GroupContentKey>();
    const seeds = { B: new RoomFileSeeds(), C: new RoomFileSeeds() };
    const queues = { B: Promise.resolve(), C: Promise.resolve() };
    const receivers = Object.fromEntries(
      recipients.map((r) => [
        name(r.card.identity),
        new FileReceiver({
          self: r.card.identity,
          forward: swarm
            ? async (m, _targets, index, packed) => {
                const from = name(r.card.identity),
                  to = from === "B" ? "C" : "B";
                await seeds[from].send(
                  m,
                  ids[to],
                  index,
                  packed,
                  new AbortController().signal,
                  {
                    sealFor: async () => {
                      const material = await seal(from, to);
                      return {
                        key: material.key,
                        envelope: hex(material.id),
                        capsule: material.capsule,
                        digest: hex(by[to].self),
                      };
                    },
                    sendSealed: async (_id, header, part) => {
                      queues[to] = queues[to].then(async () => {
                        if (header.kind === "group-file") {
                          const k = await open(
                            to,
                            from,
                            Uint8Array.fromHex(part.envelope),
                            part.capsule,
                          );
                          await receivers[to].manifest(
                            ids[from],
                            part.envelope,
                            k,
                            await k.open(0, part.body),
                          );
                        } else
                          await receivers[to].chunk(
                            ids[from],
                            part.envelope,
                            header.index - 1,
                            part.body,
                          );
                      });
                    },
                  },
                  () => true,
                );
              }
            : undefined,
          anchor: () => anchor,
          signer: r.signer,
          send: async (to, frame) => {
            // The seeding member is gone; only the sender listens.
            if (to !== ids.A) return;
            queueMicrotask(() => {
              const from = r.card.identity;
              if (frame.kind === "group-file-have")
                void holder.sender!.have(
                  from,
                  frame.envelope,
                  frame.missing,
                  frame.token,
                );
              else if (frame.kind === "group-file-ack")
                void holder.sender!.ack(
                  from,
                  frame.envelope,
                  frame.got,
                  frame.token,
                );
              else if (frame.kind === "group-file-receipt")
                void holder.sender!.receipt(from, frame.signature);
            });
          },
          authorOf: async (m) => m.author === ids.A,
          deliver: (_author, progress) => {
            if (progress.file) delivered[name(r.card.identity)] = progress.file;
          },
        }),
      ]),
    );
    // A recipient that already holds the first chunks (from before a reload).
    if (haveAlready) {
      const r = receivers.C;
      const seeded = await members(["S", "C"]);
      const s = await seeded.seal("S", "C");
      const key = await seeded.open("C", "S", s.id, s.capsule);
      await r.manifest(
        "seed",
        hex(s.id),
        key,
        await key.open(
          0,
          await s.key.seal(
            0,
            new TextEncoder().encode(JSON.stringify(manifest)),
          ),
        ),
      );
      for (let i = 0; i < haveAlready; i++) {
        const chunk = new Uint8Array(
          await file
            .slice(i * ROOM_CHUNK_BYTES, (i + 1) * ROOM_CHUNK_BYTES)
            .arrayBuffer(),
        );
        await r.chunk(
          "seed",
          hex(s.id),
          i,
          await s.key.seal(i + 1, packChunk(merkleProof(levels, i), chunk)),
        );
      }
    }
    const sender = (holder.sender = new FileSender(
      {
        self: ids.A,
        swarm,
        sealFor: async (to) => {
          const id = random(64);
          const { key, capsules } = await by.A.envelopes.sealKey(id, [
            digest(to),
          ]);
          return {
            key,
            envelope: hex(id),
            capsule: capsules.get(hex(digest(to)))!,
            digest: hex(digest(to)),
          };
        },
        sendSealed: async (to, header, part: SealedPart) => {
          const who = name(to);
          const receiver = receivers[who];
          queueMicrotask(async () => {
            if (header.kind === "group-file") {
              const key = await by[who].envelopes.openKey(
                by.A.self,
                Buffer.from(part.envelope, "hex"),
                part.capsule,
              );
              keys.set(who + part.envelope, key);
              await receiver.manifest(
                ids.A,
                part.envelope,
                key,
                await key.open(0, part.body),
              );
            } else {
              chunksSent[who as "B" | "C"]++;
              await receiver.chunk(
                ids.A,
                part.envelope,
                header.index - 1,
                part.body,
              );
            }
          });
        },
        reachable: () => true,
        seated: () => true,
        member: () => true,
        verifyReceipt: async (from, m: FileManifest, signature) => {
          try {
            await verifyRollingSignature(
              from,
              fileReceiptBytes(anchor, m, from),
              signature,
            );
            return true;
          } catch {
            return false;
          }
        },
        wake: (signal) =>
          new Promise((resolve) => {
            const timer = setTimeout(resolve, 20);
            signal.addEventListener("abort", () => clearTimeout(timer), {
              once: true,
            });
          }),
        waiting: () => {},
      },
      manifest,
      file,
      levels,
      [ids.B, ids.C],
    ));
    let confirmed = 0;
    await sender.run(AbortSignal.timeout(30_000), (bytes) => {
      confirmed = bytes;
    });
    await Promise.all(Object.values(queues));
    seeds.B.close();
    seeds.C.close();
    return { manifest, file, delivered, chunksSent, confirmed, sender, ids };
  }

  test("both recipients get the whole file, verified, with signed receipts", async () => {
    const { manifest, file, delivered, chunksSent, confirmed, sender, ids } =
      await transfer(1024 * 1024);
    expect(manifest.chunks).toBe(18);
    for (const who of ["B", "C"]) {
      const got = new Uint8Array(await delivered[who].arrayBuffer());
      expect(hex(got)).toBe(hex(new Uint8Array(await file.arrayBuffer())));
    }
    expect(chunksSent).toEqual({ B: 18, C: 18 });
    expect(confirmed).toBe(file.size);
    expect([...sender.confirmed].sort()).toEqual([ids.B, ids.C].sort());
  });

  test("two willing recipients re-seal for each other and the author sends each chunk once", async () => {
    const { file, delivered, chunksSent, manifest, sender, ids } =
      await transfer(1024 * 1024, 0, true);
    expect(chunksSent.B + chunksSent.C).toBe(manifest.chunks);
    for (const to of ["B", "C"])
      expect(await delivered[to].arrayBuffer()).toEqual(
        await file.arrayBuffer(),
      );
    expect([...sender.confirmed].sort()).toEqual([ids.B, ids.C].sort());
  });
  test("a recipient that already holds part of a file is sent only the rest", async () => {
    const { delivered, chunksSent, file } = await transfer(1024 * 1024, 9);
    expect(chunksSent).toEqual({ B: 18, C: 9 });
    const got = new Uint8Array(await delivered.C.arrayBuffer());
    expect(hex(got)).toBe(hex(new Uint8Array(await file.arrayBuffer())));
  });
});
