/**
 * Files in a room: one reader per ciphertext, checked against the author's
 * signed root, stored and resumed by (file id, chunk index). See
 * roomContent.ts for the records' cryptography.
 *
 * Sender: for each recipient it seals a fresh content key and sends the
 * signed manifest under it (index 0). The recipient answers with the chunks
 * it still misses (`group-file-have`), from its store, so a reload on either
 * side resends only those. Chunks follow at index i + 1, at most WINDOW
 * unacknowledged per recipient; the recipient acknowledges runs of them
 * with a token of its own content key (`group-file-ack`) and, once the file
 * verifies whole, signs a receipt over its root (`group-file-receipt`).
 *
 * A chunk is accepted from whichever member sealed it to this recipient
 * under that member's own content key, provided the manifest it came with
 * carries the author's signature: the path a later swarm needs, where a
 * member that holds chunk i re-seals it for another recipient.
 */
import type { RoomFileProgress } from "../session";
import type { GroupContentKey } from "./groupEnvelopeApi";
import {
  fileLevels,
  fileReceiptBytes,
  merkleProof,
  packChunk,
  verifyChunk,
  verifyFileManifest,
  type FileManifest,
  type SealedPart,
} from "./roomContent";
import type { RollingSigner } from "./rollingGroupKeys";
import { hex } from "./volunteerChannels";

/** Chunks in flight to one recipient before it acknowledges them. */
export const FILE_WINDOW = 8;
/** A recipient acknowledges every this many chunks, and the last. */
const ACK_EVERY = 4;
const MANIFEST_RETRY_MS = 5000;
const CHUNK_RETRY_MS = 15_000;
const utf8 = new TextEncoder();

/** The part of the room's reload store files use. */
export type FileStorage = {
  put(path: (string | number)[], value: unknown): Promise<void>;
  get<T>(path: (string | number)[]): Promise<T | undefined>;
  list<T>(...path: string[]): Promise<T[]>;
  drop(...path: (string | number)[]): Promise<void>;
};

/** Ranges [start, end) of the indices set in `bits` below `count`, or not. */
export function ranges(bits: Uint8Array, count: number, set: boolean) {
  const out: [number, number][] = [];
  let start = -1;
  for (let i = 0; i <= count; i++) {
    const on = i < count && !!(bits[i >> 3] & (1 << (i & 7))) === set;
    if (on && start < 0) start = i;
    if (!on && start >= 0) {
      out.push([start, i]);
      start = -1;
    }
  }
  return out;
}
const expand = (list: unknown, count: number): number[] | undefined => {
  if (!Array.isArray(list) || list.length > 4096) return;
  const out: number[] = [];
  let last = -1;
  for (const entry of list as unknown[]) {
    if (
      !Array.isArray(entry) ||
      entry.length !== 2 ||
      !Number.isSafeInteger(entry[0]) ||
      !Number.isSafeInteger(entry[1]) ||
      entry[0] <= last ||
      entry[1] <= entry[0] ||
      entry[1] > count
    )
      return;
    for (let i = entry[0]; i < entry[1]; i++) out.push(i);
    last = entry[1];
  }
  return out;
};
const tokenData = (kind: string, envelope: string, value: unknown) =>
  utf8.encode(JSON.stringify(["p2party/one-room/file", kind, envelope, value]));

// ---------------------------------------------------------------- sender

export type FileSenderHost = {
  self: string;
  /** Seal a fresh content key for one recipient alone. */
  sealFor(
    to: string,
    signal: AbortSignal,
  ): Promise<
    | {
        key: GroupContentKey;
        envelope: string;
        capsule: Uint8Array;
        digest: string;
      }
    | undefined
  >;
  /** Hand one recipient's part of a sealed record to the link toward it. */
  sendSealed(
    to: string,
    header: { kind: "group-file" | "group-chunk"; index: number },
    part: SealedPart,
  ): Promise<void>;
  reachable(to: string): boolean;
  /** Still holds a seat (a paused seat waits). */
  seated(id: string): boolean;
  /** A current, unpaused member. */
  member(id: string): boolean;
  verifyReceipt(
    from: string,
    manifest: FileManifest,
    signature: string,
  ): Promise<boolean>;
  /** Resolves on any change worth looking again for. */
  wake(signal: AbortSignal): Promise<void>;
  waiting(ids: string[]): void;
};
type Outgoing = {
  key?: GroupContentKey;
  envelope?: string;
  manifestPart?: SealedPart;
  manifestAt: number;
  missing?: number[];
  inflight: Map<number, number>;
  acked: Set<number>;
};

/** Sends one file to each recipient, under a key only it can open. */
export class FileSender {
  private readonly peers = new Map<string, Outgoing>();
  private readonly done: Set<string>;
  private kick?: () => void;
  constructor(
    private readonly host: FileSenderHost,
    readonly manifest: FileManifest,
    private readonly source: Blob,
    private levels: Uint8Array[][] | undefined,
    readonly audience: readonly string[],
    done: Iterable<string> = [],
    private readonly saveDone?: (done: string[]) => Promise<void>,
  ) {
    this.done = new Set(done);
  }
  get confirmed(): readonly string[] {
    return [...this.done];
  }
  private peer(id: string) {
    let p = this.peers.get(id);
    if (!p)
      this.peers.set(
        id,
        (p = { manifestAt: 0, inflight: new Map(), acked: new Set() }),
      );
    return p;
  }
  private wakeUp() {
    this.kick?.();
  }
  /** The bytes every remaining recipient acknowledged. */
  private confirmedBytes() {
    const open = this.audience.filter((id) => !this.done.has(id));
    if (!open.length) return this.manifest.size;
    const least = Math.min(
      ...open.map((id) => this.peers.get(id)?.acked.size ?? 0),
    );
    return Math.min(this.manifest.size, least * this.manifest.chunk);
  }
  async run(signal: AbortSignal, confirmed: (bytes: number) => void) {
    this.levels ??= await fileLevels(this.source, this.manifest);
    for (;;) {
      signal.throwIfAborted();
      const open = this.audience.filter(
        (id) => !this.done.has(id) && this.host.seated(id),
      );
      if (!open.length) {
        if (!this.audience.some((id) => this.done.has(id)))
          throw Error("Everyone you were sending to has left.");
        confirmed(this.manifest.size);
        return;
      }
      const waiting: string[] = [];
      for (const id of open) {
        if (!this.host.member(id) || !this.host.reachable(id)) {
          waiting.push(id);
          continue;
        }
        try {
          if (!(await this.step(id, signal))) waiting.push(id);
        } catch {
          signal.throwIfAborted();
          waiting.push(id);
        }
      }
      this.host.waiting(waiting);
      confirmed(this.confirmedBytes());
      const pause = new AbortController();
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 1000);
        this.kick = () => {
          clearTimeout(timer);
          resolve();
        };
        void this.host
          .wake(AbortSignal.any([signal, pause.signal]))
          .then(this.kick)
          .catch(() => {});
      });
      pause.abort();
      this.kick = undefined;
    }
  }
  /** One recipient's next step; false while it waits for prekeys. */
  private async step(id: string, signal: AbortSignal) {
    const p = this.peer(id);
    const now = Date.now();
    if (!p.key) {
      const sealed = await this.host.sealFor(id, signal);
      if (!sealed) return false;
      p.key = sealed.key;
      p.envelope = sealed.envelope;
      p.missing = undefined;
      p.inflight.clear();
      p.manifestPart = {
        to: sealed.digest,
        envelope: sealed.envelope,
        capsule: sealed.capsule,
        body: await sealed.key.seal(
          0,
          utf8.encode(JSON.stringify(this.manifest)),
        ),
      };
      p.manifestAt = 0;
    }
    if (!p.missing) {
      if (now - p.manifestAt >= MANIFEST_RETRY_MS) {
        p.manifestAt = now;
        await this.host.sendSealed(
          id,
          { kind: "group-file", index: 0 },
          p.manifestPart!,
        );
      }
      return true;
    }
    for (const [index, at] of p.inflight)
      if (now - at > CHUNK_RETRY_MS) {
        p.inflight.delete(index);
        p.missing.unshift(index);
      }
    while (p.inflight.size < FILE_WINDOW && p.missing.length) {
      const index = p.missing.shift()!;
      if (p.acked.has(index)) continue;
      const start = index * this.manifest.chunk;
      const chunk = new Uint8Array(
        await this.source
          .slice(start, start + this.manifest.chunk)
          .arrayBuffer(),
      );
      const body = await p.key.seal(
        index + 1,
        packChunk(merkleProof(this.levels!, index), chunk),
      );
      p.inflight.set(index, Date.now());
      await this.host.sendSealed(
        id,
        { kind: "group-chunk", index: index + 1 },
        {
          to: p.manifestPart!.to,
          envelope: p.envelope!,
          capsule: new Uint8Array(0),
          body,
        },
      );
    }
    return true;
  }
  /** The recipient's list of chunks it still misses. */
  async have(
    from: string,
    envelope: unknown,
    missing: unknown,
    token: unknown,
  ) {
    const p = this.peers.get(from);
    if (
      !p?.key ||
      typeof envelope !== "string" ||
      envelope !== p.envelope ||
      typeof token !== "string"
    )
      return;
    const list = expand(missing, this.manifest.chunks);
    if (!list) return;
    const expected = hex(
      await p.key.receipt(tokenData("have", envelope, missing)),
    );
    if (expected !== token) return;
    for (let i = 0; i < this.manifest.chunks; i++)
      if (!list.includes(i)) p.acked.add(i);
    p.missing = list.filter((i) => !p.inflight.has(i));
    this.wakeUp();
  }
  /** A run of chunks the recipient verified and stored. */
  async ack(from: string, envelope: unknown, got: unknown, token: unknown) {
    const p = this.peers.get(from);
    if (
      !p?.key ||
      typeof envelope !== "string" ||
      envelope !== p.envelope ||
      typeof token !== "string"
    )
      return;
    const list = expand(got, this.manifest.chunks);
    if (!list) return;
    const expected = hex(await p.key.receipt(tokenData("ack", envelope, got)));
    if (expected !== token) return;
    for (const i of list) {
      p.inflight.delete(i);
      p.acked.add(i);
    }
    this.wakeUp();
  }
  /** The recipient's signed receipt of the whole file. */
  async receipt(from: string, signature: unknown) {
    if (
      this.done.has(from) ||
      typeof signature !== "string" ||
      !(await this.host.verifyReceipt(from, this.manifest, signature))
    )
      return;
    this.done.add(from);
    const p = this.peers.get(from);
    p?.key?.wipe();
    this.peers.delete(from);
    await this.saveDone?.([...this.done]);
    this.wakeUp();
  }
  /** The recipient reloaded or lost this envelope: seal again for it. */
  forget(id: string, envelope?: string) {
    const p = this.peers.get(id);
    if (!p || (envelope && p.envelope !== envelope)) return;
    p.key?.wipe();
    this.peers.delete(id);
    this.wakeUp();
  }
  close() {
    for (const p of this.peers.values()) p.key?.wipe();
    this.peers.clear();
    this.wakeUp();
  }
}

// -------------------------------------------------------------- receiver

/** Where a recipient keeps a file's verified chunks, by index. */
export type ChunkStore = {
  put(index: number, chunk: Uint8Array): Promise<void>;
  file(manifest: FileManifest): Promise<File>;
  drop(): Promise<void>;
};
/** Chunks in the room's reload store, or in memory without one. */
export function keyedChunks(fileId: string, storage?: FileStorage): ChunkStore {
  const memory = new Map<number, Uint8Array>();
  return {
    async put(index, chunk) {
      if (storage)
        await storage.put(
          ["file-chunk", fileId, index],
          Uint8Array.from(chunk),
        );
      else memory.set(index, Uint8Array.from(chunk));
    },
    async file(manifest) {
      const parts: BlobPart[] = [];
      for (let i = 0; i < manifest.chunks; i++) {
        const chunk = storage
          ? await storage.get<Uint8Array<ArrayBuffer>>([
              "file-chunk",
              fileId,
              i,
            ])
          : memory.get(i);
        if (!chunk) throw Error("The browser lost a saved file chunk.");
        parts.push(chunk as Uint8Array<ArrayBuffer>);
      }
      return new File(parts, manifest.name, {
        type: "application/octet-stream",
      });
    },
    async drop() {
      memory.clear();
      await storage?.drop("file-chunk", fileId);
    },
  };
}
/** Chunks written at their offsets into the origin-private file system. */
export async function opfsChunks(
  fileId: string,
  chunkBytes: number,
): Promise<ChunkStore | undefined> {
  const storage = (globalThis.navigator as Navigator | undefined)?.storage;
  if (!storage?.getDirectory) return undefined;
  try {
    const root = await storage.getDirectory();
    const dir = await root.getDirectoryHandle("p2party-room-files", {
      create: true,
    });
    const handle = await dir.getFileHandle(fileId, { create: true });
    if (typeof handle.createWritable !== "function") return undefined;
    return {
      async put(index, chunk) {
        const writable = await handle.createWritable({
          keepExistingData: true,
        });
        try {
          await writable.write({
            type: "write",
            position: index * chunkBytes,
            data: Uint8Array.from(chunk),
          });
        } finally {
          await writable.close();
        }
      },
      async file(manifest) {
        const file = await handle.getFile();
        if (file.size !== manifest.size)
          throw Error("The saved file has the wrong size.");
        return new File([file], manifest.name, {
          type: "application/octet-stream",
        });
      },
      drop: () => dir.removeEntry(fileId).catch(() => {}),
    };
  } catch {
    return undefined;
  }
}

export type FileReceiverHost = {
  self: string;
  anchor(): string;
  signer: RollingSigner;
  storage?: FileStorage;
  /** Route a control record to a member, directly or via the coordinator. */
  send(
    to: string,
    frame: Record<string, unknown> & { kind: string },
  ): Promise<void>;
  /** The author is a member of the roster the manifest names. */
  authorOf(manifest: FileManifest): Promise<boolean>;
  deliver(
    author: string,
    progress: RoomFileProgress,
    transferId: string,
  ): void | Promise<void>;
  /** Use the origin-private file system for chunks when it is there. */
  opfs?: boolean;
};
type Incoming = {
  manifest: FileManifest;
  have: Uint8Array;
  count: number;
  store: ChunkStore;
  complete: boolean;
  receipt?: string;
};

/** Receives files, from their author or from any member that re-seals. */
export class FileReceiver {
  private readonly files = new Map<string, Incoming>();
  private readonly keys = new Map<
    string,
    {
      file: string;
      key: GroupContentKey;
      sealer: string;
      envelope: string;
      pending: number[];
    }
  >();
  private readonly writing = new Map<string, Promise<unknown>>();
  constructor(private readonly host: FileReceiverHost) {}

  private async incoming(manifest: FileManifest): Promise<Incoming> {
    const known = this.files.get(manifest.file);
    if (known) {
      if (known.manifest.root !== manifest.root)
        throw Error("Two manifests name one file.");
      return known;
    }
    const saved = await this.host.storage?.get<{
      manifest: FileManifest;
      have: Uint8Array;
      complete?: boolean;
      receipt?: string;
    }>(["file-in", manifest.file]);
    const store =
      (this.host.opfs && (await opfsChunks(manifest.file, manifest.chunk))) ||
      keyedChunks(manifest.file, this.host.storage);
    const have =
      saved?.manifest.root === manifest.root
        ? Uint8Array.from(saved.have)
        : new Uint8Array(Math.ceil(manifest.chunks / 8));
    let count = 0;
    for (let i = 0; i < manifest.chunks; i++)
      if (have[i >> 3] & (1 << (i & 7))) count++;
    const entry: Incoming = {
      manifest,
      have,
      count,
      store,
      complete: !!saved?.complete && saved.manifest.root === manifest.root,
      receipt:
        saved?.manifest.root === manifest.root ? saved.receipt : undefined,
    };
    this.files.set(manifest.file, entry);
    return entry;
  }
  private save(entry: Incoming) {
    return this.host.storage?.put(["file-in", entry.manifest.file], {
      manifest: entry.manifest,
      have: entry.have,
      complete: entry.complete,
      ...(entry.receipt && { receipt: entry.receipt }),
    });
  }

  /** A manifest sealed to this member by `sealer` under `key`. */
  async manifest(
    sealer: string,
    envelope: string,
    key: GroupContentKey,
    plain: Uint8Array,
  ) {
    const manifest = await verifyFileManifest(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain)),
      this.host.anchor(),
    );
    if (!(await this.host.authorOf(manifest)))
      throw Error("The file's author is not in its room.");
    const entry = await this.incoming(manifest);
    this.keys.set(sealer + "/" + envelope, {
      file: manifest.file,
      key,
      sealer,
      envelope,
      pending: [],
    });
    if (entry.complete && entry.receipt) {
      await this.sendReceipt(entry);
      return;
    }
    const missing = ranges(entry.have, manifest.chunks, false);
    await this.host.send(sealer, {
      kind: "group-file-have",
      from: this.host.self,
      to: sealer,
      envelope,
      missing,
      token: hex(await key.receipt(tokenData("have", envelope, missing))),
    });
  }

  /** Whether a chunk record's envelope is one this member opened. */
  knows(sealer: string, envelope: string) {
    return this.keys.has(sealer + "/" + envelope);
  }

  /** Chunk `index` (0-based) of a file, sealed by `sealer`. */
  async chunk(
    sealer: string,
    envelope: string,
    index: number,
    body: Uint8Array,
  ) {
    const slot = this.keys.get(sealer + "/" + envelope);
    if (!slot) throw Error("Unknown file envelope.");
    const entry = this.files.get(slot.file)!;
    const plain = await slot.key.open(index + 1, body);
    const chunk = await verifyChunk(entry.manifest, index, plain);
    // One write at a time per file, in arrival order.
    const previous = this.writing.get(slot.file) ?? Promise.resolve();
    const task = previous.then(async () => {
      if (entry.complete) return;
      const bit = 1 << (index & 7);
      if (!(entry.have[index >> 3] & bit)) {
        await entry.store.put(index, chunk);
        entry.have[index >> 3] |= bit;
        entry.count++;
        await this.save(entry);
      }
      slot.pending.push(index);
      const last = entry.count === entry.manifest.chunks;
      if (slot.pending.length >= ACK_EVERY || last) {
        const bits = new Uint8Array(entry.have.length);
        for (const i of slot.pending) bits[i >> 3] |= 1 << (i & 7);
        slot.pending = [];
        const got = ranges(bits, entry.manifest.chunks, true);
        await this.host.send(sealer, {
          kind: "group-file-ack",
          from: this.host.self,
          to: sealer,
          envelope,
          got,
          token: hex(await slot.key.receipt(tokenData("ack", envelope, got))),
        });
      }
      await this.host.deliver(
        entry.manifest.author,
        {
          filename: entry.manifest.name,
          mimeType: entry.manifest.type,
          savedSize: Math.min(
            entry.manifest.size,
            entry.count * entry.manifest.chunk,
          ),
          totalSize: entry.manifest.size,
        },
        entry.manifest.file,
      );
      if (last) await this.finish(entry);
    });
    this.writing.set(
      slot.file,
      task.catch(() => {}),
    );
    await task;
  }

  private async finish(entry: Incoming) {
    const file = await entry.store.file(entry.manifest);
    entry.complete = true;
    entry.receipt = await this.host.signer.sign(
      fileReceiptBytes(this.host.anchor(), entry.manifest, this.host.self),
    );
    await this.save(entry);
    await this.host.deliver(
      entry.manifest.author,
      {
        filename: entry.manifest.name,
        mimeType: entry.manifest.type,
        savedSize: entry.manifest.size,
        totalSize: entry.manifest.size,
        file,
      },
      entry.manifest.file,
    );
    await this.sendReceipt(entry);
  }
  private sendReceipt(entry: Incoming) {
    return this.host.send(entry.manifest.author, {
      kind: "group-file-receipt",
      from: this.host.self,
      to: entry.manifest.author,
      file: entry.manifest.file,
      root: entry.manifest.root,
      signature: entry.receipt!,
    });
  }
  /** The sealer reloaded or left: its envelopes open nothing now. */
  forget(sealer: string) {
    for (const [name, slot] of this.keys)
      if (slot.sealer === sealer) this.keys.delete(name);
  }
}
