/**
 * Files in a room: one reader per ciphertext, checked against the author's
 * signed root, stored and resumed by (file id, chunk index). See
 * roomContent.ts for the records' cryptography.
 *
 * Sender: for each recipient it seals a fresh content key and sends the
 * signed manifest under it (index 0). The recipient answers with the chunks
 * it still misses (`group-file-have`), from its store, so a reload on either
 * side resends only those. Chunks follow at index i + 1, at most WINDOW
 * unacknowledged per recipient, none AHEAD or more past the first one
 * unacknowledged; the recipient refuses one that far past the first it
 * lacks. It acknowledges runs of them with a token of its own content key
 * (`group-file-ack`) and, after verification and application handoff, signs
 * a receipt over its root (`group-file-receipt`).
 *
 * A chunk is accepted from whichever member sealed it to this recipient
 * under that member's own content key, provided the manifest it came with
 * carries the author's signature: the path a later swarm needs, where a
 * member that holds chunk i re-seals it for another recipient.
 */
import { memberDigest } from "./groupEnvelopeSession";
import { sha512 } from "@p2party/crypto";
import type { FileProgress } from "@p2party/session";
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
import { ROOM_FILES_DIRECTORY } from "./browserStorage";
export { ROOM_FILES_DIRECTORY };

/** Chunks in flight to one recipient before it acknowledges them. */
export const FILE_WINDOW = 8;
/** How far past the first chunk a recipient lacks it takes one: a chunk
 * further on would make its store allocate up to it. A sender stays within
 * this of the first chunk not acknowledged, which a recipient holds. */
const AHEAD = 2 * FILE_WINDOW;
/** A recipient acknowledges every this many chunks, and the last. */
const ACK_EVERY = 4;
const MANIFEST_RETRY_MS = 5000;
const CHUNK_RETRY_MS = 15_000;
/** An incomplete file not written to for this long is dropped at start. */
const INCOMPLETE_KEPT_MS = 24 * 60 * 60_000;
const utf8 = new TextEncoder();

/** The part of the room's reload store files use. */
export type FileStorage = {
  put(path: (string | number)[], value: unknown): Promise<void>;
  putAll(entries: [(string | number)[], unknown][]): Promise<void>;
  fileChunkIds(): Promise<string[]>;
  get<T>(path: (string | number)[]): Promise<T | undefined>;
  list<T>(...path: string[]): Promise<T[]>;
  drop(...path: (string | number)[]): Promise<void>;
};

/** Whether index `i` is set in `bits`. */
const held = (bits: Uint8Array, i: number) => !!(bits[i >> 3] & (1 << (i & 7)));
/** The first index from `from` on that is not set in `bits`, or `count`. */
const firstMissing = (bits: Uint8Array, from: number, count: number) => {
  while (from < count && held(bits, from)) from++;
  return from;
};
/** Ranges [start, end) of the indices set in `bits` below `count`, or not. */
export function ranges(bits: Uint8Array, count: number, set: boolean) {
  const out: [number, number][] = [];
  let start = -1;
  for (let i = 0; i <= count; i++) {
    const on = i < count && held(bits, i) === set;
    if (on && start < 0) start = i;
    if (!on && start >= 0) {
      out.push([start, i]);
      start = -1;
    }
  }
  return out;
}
/** Encode only this ACK's verified indices. Scanning the whole file bitmap
 * every ACK_EVERY chunks would make the receiver's total work quadratic. */
function ackRanges(pending: number[]) {
  const out: [number, number][] = [];
  for (const index of pending.sort((a, b) => a - b)) {
    const last = out[out.length - 1];
    if (!last || index > last[1]) out.push([index, index + 1]);
    else if (index === last[1]) last[1]++;
    // A repeated index already belongs to the last range.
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
  /** Enable cooperation among the original recipients of this send. */
  swarm?: boolean;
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
  /** The chunks still to send, read from `next` on: no shifting. */
  missing?: number[];
  next: number;
  /** Chunks to send again first, after their acknowledgement timed out. */
  again: number[];
  inflight: Map<number, number>;
  acked: Set<number>;
  /** The first chunk not acknowledged, as of the last step. */
  floor: number;
};

/** Sends one file to each recipient, under a key only it can open. */
export class FileSender {
  private readonly peers = new Map<string, Outgoing>();
  private readonly done: Set<string>;
  private kick?: () => void;
  private swarmDigests?: Promise<string[]>;
  private readonly deferredSince = new Map<number, number>();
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
        (p = {
          manifestAt: 0,
          next: 0,
          again: [],
          inflight: new Map(),
          acked: new Set(),
          floor: 0,
        }),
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
      await Promise.all(
        open.map(async (id) => {
          // Its receipt may have come while an earlier one stepped.
          if (this.done.has(id)) return;
          if (!this.host.member(id) || !this.host.reachable(id)) {
            waiting.push(id);
            return;
          }
          try {
            if (!(await this.step(id, signal))) waiting.push(id);
          } catch {
            signal.throwIfAborted();
            waiting.push(id);
          }
        }),
      );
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
    const cohort =
      this.host.swarm && this.audience.length >= 2 && this.audience.length <= 8;
    if (cohort)
      this.swarmDigests ??= Promise.all(
        this.audience.map(
          async (peer) => (await memberDigest(this.manifest.anchor, peer)).hex,
        ),
      );
    if (!p.key) {
      const sealed = await this.host.sealFor(id, signal);
      if (!sealed) return false;
      p.key = sealed.key;
      p.envelope = sealed.envelope;
      p.missing = undefined;
      p.next = 0;
      p.again = [];
      p.inflight.clear();
      p.manifestPart = {
        to: sealed.digest,
        envelope: sealed.envelope,
        capsule: sealed.capsule,
        body: await sealed.key.seal(
          0,
          utf8.encode(
            JSON.stringify(
              this.swarmDigests
                ? { ...this.manifest, swarm: await this.swarmDigests }
                : this.manifest,
            ),
          ),
        ),
      };
      p.manifestAt = 0;
    }
    if (!p.missing || p.acked.size === this.manifest.chunks) {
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
        p.again.push(index);
      }
    // Never AHEAD or more past the first chunk not acknowledged: the
    // recipient refuses those. The missing ones are in ascending order; one
    // resent after a timeout was within reach when it was first sent.
    while (p.acked.has(p.floor)) p.floor++;
    while (
      p.inflight.size < FILE_WINDOW &&
      (p.again.length ||
        (p.next < p.missing.length && p.missing[p.next] < p.floor + AHEAD))
    ) {
      const index = p.again.length ? p.again.pop()! : p.missing[p.next++];
      if (p.acked.has(index) || p.inflight.has(index)) continue;
      // Each stripe initially goes to one audience member. A missing helper costs
      // at most one retry interval before the author sends this reader its own copy.
      const owner = this.audience[index % this.audience.length];
      if (
        cohort &&
        owner !== id &&
        this.host.member(owner) &&
        this.host.reachable(owner)
      ) {
        const first = this.deferredSince.get(index) ?? now;
        if (!this.deferredSince.has(index))
          this.deferredSince.set(index, first);
        if (now - first < CHUNK_RETRY_MS) {
          p.inflight.set(index, first);
          continue;
        }
      }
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
    const expected = (
      await p.key.receipt(tokenData("have", envelope, missing))
    ).toHex();
    if (expected !== token) return;
    // Linear in the file's chunks: a set of the missing ones, one pass.
    const wanted = new Set(list);
    // A resumed receiver can have lost bytes it previously acknowledged.
    for (const i of wanted) p.acked.delete(i);
    p.floor = 0;
    for (let i = 0; i < this.manifest.chunks; i++)
      if (!wanted.has(i)) p.acked.add(i);
    p.missing = list.filter((i) => !p.inflight.has(i));
    p.next = 0;
    p.again = [];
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
    const expected = (
      await p.key.receipt(tokenData("ack", envelope, got))
    ).toHex();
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

/** Verified room pieces are re-sealed under a dedicated key for each authorized reader. */
export class RoomFileSeeds {
  private readonly keys = new Map<
    string,
    {
      to: string;
      used: number;
      sealed: NonNullable<Awaited<ReturnType<FileSenderHost["sealFor"]>>>;
    }
  >();
  async send(
    manifest: FileManifest,
    to: string,
    index: number,
    packed: Uint8Array,
    signal: AbortSignal,
    host: Pick<FileSenderHost, "sealFor" | "sendSealed">,
    authorized: () => boolean,
  ) {
    if (!authorized()) return;
    const id = JSON.stringify([
      manifest.author,
      manifest.file,
      manifest.root,
      to,
    ]);
    let state = this.keys.get(id);
    if (!state) {
      if (this.keys.size >= 32) {
        const [name, old] = [...this.keys].reduce((a, b) =>
          a[1].used < b[1].used ? a : b,
        );
        old.sealed.key.wipe();
        this.keys.delete(name);
      }
      const sealed = await host.sealFor(to, signal);
      if (!sealed) return;
      if (signal.aborted || !authorized()) {
        sealed.key.wipe();
        return;
      }
      state = { to, used: Date.now(), sealed };
      this.keys.set(id, state);
      try {
        await host.sendSealed(
          to,
          { kind: "group-file", index: 0 },
          {
            to: sealed.digest,
            envelope: sealed.envelope,
            capsule: sealed.capsule,
            body: await sealed.key.seal(
              0,
              utf8.encode(JSON.stringify(manifest)),
            ),
          },
        );
      } catch (e) {
        this.forget(to, sealed.envelope);
        throw e;
      }
    }
    const { sealed } = state;
    state.used = Date.now();
    const body = await sealed.key.seal(index + 1, packed);
    if (!signal.aborted && authorized())
      await host.sendSealed(
        to,
        { kind: "group-chunk", index: index + 1 },
        {
          to: sealed.digest,
          envelope: sealed.envelope,
          capsule: new Uint8Array(0),
          body,
        },
      );
  }
  forget(to: string, envelope?: string) {
    for (const [id, s] of this.keys)
      if (s.to === to && (!envelope || s.sealed.envelope === envelope)) {
        s.sealed.key.wipe();
        this.keys.delete(id);
      }
  }
  close() {
    for (const s of this.keys.values()) s.sealed.key.wipe();
    this.keys.clear();
  }
}

// -------------------------------------------------------------- receiver

/** Where a recipient keeps a file's verified chunks, by index. */
export type ChunkStore = {
  /** Write a chunk. It is durable once a later `commit` resolves. */
  put(
    index: number,
    chunk: Uint8Array,
    inventory: () => SavedFile,
  ): Promise<void>;
  /** Make every chunk written so far durable. */
  commit(): Promise<void>;
  /** Enough is written that a commit is due. */
  due(): boolean;
  file(manifest: FileManifest): Promise<File>;
  drop(): Promise<void>;
};

/** A file's address in this recipient's stores: one per author and file
 * id, so no member can take another's file over by naming its id. */
export async function fileStoreId(author: string, file: string) {
  return (
    await sha512(
      utf8.encode(`p2party/one-room/file-store/v1\0${author}\0${file}`),
    )
  )
    .subarray(0, 32)
    .toHex();
}

/** Chunks in the room's reload store, or in memory without one. */
export function keyedChunks(
  storeId: string,
  storage?: FileStorage,
): ChunkStore {
  const memory = new Map<number, Uint8Array>();
  return {
    async put(index, chunk, inventory) {
      if (storage)
        await storage.putAll([
          [["file-chunk", storeId, index], Uint8Array.from(chunk)],
          [["file-in", storeId], inventory()],
        ]);
      else memory.set(index, Uint8Array.from(chunk));
    },
    commit: () => Promise.resolve(),
    due: () => false,
    async file(manifest) {
      const parts: BlobPart[] = [];
      for (let i = 0; i < manifest.chunks; i++) {
        const chunk = storage
          ? await storage.get<Uint8Array<ArrayBuffer>>([
              "file-chunk",
              storeId,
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
      await storage?.drop("file-chunk", storeId);
    },
  };
}

async function roomFilesDirectory(room: string, create: boolean) {
  const storage = (globalThis.navigator as Navigator | undefined)?.storage;
  if (!storage?.getDirectory) return undefined;
  const root = await storage.getDirectory();
  const top = await root.getDirectoryHandle(ROOM_FILES_DIRECTORY, { create });
  return top.getDirectoryHandle(room, { create });
}

/**
 * Chunks written at their offsets into the origin-private file system,
 * under the room's own directory. One writable stays open per file and is
 * committed whenever the bytes written since the last commit reach half of
 * what is committed (at least 8 MiB): reopening a writable copies the file,
 * so committing every chunk would cost the square of the file's size.
 *
 * `extent` is where the chunks the recipient durably recorded as received
 * end. The file is kept only up to there: cut there when first reopened, and
 * started empty when the recipient recorded none.
 */
export async function opfsChunks(
  room: string,
  storeId: string,
  chunkBytes: number,
  extent: number,
): Promise<ChunkStore | undefined> {
  try {
    const dir = await roomFilesDirectory(room, true);
    if (!dir) return undefined;
    const handle = await dir.getFileHandle(storeId, { create: true });
    if (typeof handle.createWritable !== "function") return undefined;
    if (extent && (await handle.getFile()).size < extent) return undefined;
    let writable: FileSystemWritableFileStream | undefined;
    let committed = extent;
    let cut = extent > 0;
    let pending = 0;
    let queue: Promise<unknown> = Promise.resolve();
    const serial = <T>(task: () => Promise<T>) => {
      const run = queue.then(task, task);
      queue = run.catch(() => {});
      return run;
    };
    const commit = () =>
      serial(async () => {
        const open = writable;
        writable = undefined;
        if (!open) return;
        await open.close();
        committed += pending;
        pending = 0;
      });
    return {
      put: (index, chunk) =>
        serial(async () => {
          if (!writable) {
            const open = await handle.createWritable({
              keepExistingData: committed > 0,
            });
            if (cut) await open.truncate(extent);
            cut = false;
            writable = open;
          }
          await writable.write({
            type: "write",
            position: index * chunkBytes,
            data: Uint8Array.from(chunk),
          });
          pending += chunk.length;
        }),
      commit,
      due: () => pending >= Math.max(8 * 2 ** 20, committed / 2),
      async file(manifest) {
        await commit();
        const file = await handle.getFile();
        if (file.size !== manifest.size)
          throw Error("The saved file has the wrong size.");
        return new File([file], manifest.name, {
          type: "application/octet-stream",
        });
      },
      drop: () =>
        serial(async () => {
          await writable?.abort().catch(() => {});
          writable = undefined;
          await dir.removeEntry(storeId).catch(() => {});
        }),
    };
  } catch {
    return undefined;
  }
}

/**
 * Remove what a room left in the origin-private file system: every file of
 * its directory but those still being received (`keep`), and the files an
 * older release wrote at the top of the directory.
 */
export async function cleanRoomFiles(
  room: string,
  keep: ReadonlySet<string>,
): Promise<void> {
  const storage = (globalThis.navigator as Navigator | undefined)?.storage;
  if (!storage?.getDirectory) return;
  try {
    const root = await storage.getDirectory();
    const top = await root.getDirectoryHandle(ROOM_FILES_DIRECTORY, {
      create: true,
    });
    const entries = (
      top as unknown as {
        entries(): AsyncIterable<[string, FileSystemHandle]>;
      }
    ).entries();
    for await (const [name, entry] of entries)
      if (entry.kind === "file") await top.removeEntry(name).catch(() => {});
    const dir = await roomFilesDirectory(room, false).catch(() => undefined);
    if (!dir) return;
    const files = (
      dir as unknown as {
        entries(): AsyncIterable<[string, FileSystemHandle]>;
      }
    ).entries();
    for await (const [name] of files)
      if (!keep.has(name)) await dir.removeEntry(name).catch(() => {});
  } catch {
    /* Nothing to clean, or no file system. */
  }
}
/** Remove a room's directory of received files, when the room retires. */
export async function dropRoomFiles(room: string): Promise<void> {
  const storage = (globalThis.navigator as Navigator | undefined)?.storage;
  if (!storage?.getDirectory) return;
  try {
    const root = await storage.getDirectory();
    const top = await root.getDirectoryHandle(ROOM_FILES_DIRECTORY);
    await top.removeEntry(room, { recursive: true });
  } catch {
    /* Already gone. */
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
  /** Re-seal an author-verified piece for the other originally addressed members. */
  forward?(
    manifest: FileManifest,
    targets: readonly string[],
    index: number,
    packed: Uint8Array,
  ): Promise<void>;
  /** The author is a member of the roster the manifest names. */
  authorOf(manifest: FileManifest): Promise<boolean>;
  /**
   * The file's progress, and at the end the file. The stored copy is
   * deleted after the callback succeeds. A rejected or interrupted handoff
   * can be offered again with the same transferId.
   */
  deliver(
    author: string,
    progress: FileProgress,
    transferId: string,
  ): void | Promise<void>;
  /** This room's directory in the origin-private file system, when it may
   * use one for chunks. */
  opfs?: string;
  /** At start, before any file is stored: remove what is not `keep`. */
  clean?(keep: ReadonlySet<string>): Promise<void>;
};
type Incoming = {
  storeId: string;
  manifest: FileManifest;
  have: Uint8Array;
  backend: "opfs" | "keyed";
  count: number;
  /** The first chunk not in `have`. */
  prefix: number;
  store: ChunkStore;
  complete: boolean;
  receipt?: string;
};
/** What a recipient keeps of a file across reloads. */
type SavedFile = {
  manifest: FileManifest;
  backend?: Incoming["backend"];
  have?: Uint8Array;
  complete?: boolean;
  receipt?: string;
  at?: number;
};
/** Files a recipient receives at once, in all and from one author. */
export const FILES_IN_FLIGHT = 16;
export const FILES_IN_FLIGHT_PER_AUTHOR = 2;
/** Receipts of complete files kept for an author that asks again. */
const DONE_KEPT = 256;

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
      cohort?: string[];
    }
  >();
  private readonly writing = new Map<string, Promise<unknown>>();
  // Complete files, by store id, kept to answer a manifest sent again.
  private readonly done = new Map<
    string,
    { manifest: FileManifest; receipt: string }
  >();
  /** Settles once saved state is read and leftovers are removed. */
  private readonly started: Promise<void>;
  constructor(private readonly host: FileReceiverHost) {
    this.started = this.restore()
      .then((keep) => host.clean?.(keep))
      .catch(() => {});
  }

  private async incoming(manifest: FileManifest): Promise<Incoming> {
    await this.started;
    const storeId = await fileStoreId(manifest.author, manifest.file);
    const known = this.files.get(storeId);
    if (known) {
      if (known.manifest.root !== manifest.root)
        throw Error("Two manifests name one file.");
      return known;
    }
    const saved = await this.host.storage?.get<SavedFile>(["file-in", storeId]);
    const same = saved?.manifest.root === manifest.root;
    if (!(same && saved?.complete)) {
      const open = [...this.files.values()].filter((f) => !f.complete);
      if (
        open.length >= FILES_IN_FLIGHT ||
        open.filter((f) => f.manifest.author === manifest.author).length >=
          FILES_IN_FLIGHT_PER_AUTHOR
      )
        throw Error("Too many files are arriving at once.");
    }
    const have =
      same && saved?.have
        ? Uint8Array.from(saved.have)
        : new Uint8Array(Math.ceil(manifest.chunks / 8));
    let count = 0,
      last = -1;
    for (let i = 0; i < manifest.chunks; i++)
      if (held(have, i)) {
        count++;
        last = i;
      }
    const extent = Math.min(manifest.size, (last + 1) * manifest.chunk);
    // Older inventories did not name the backend. A saved keyed chunk
    // distinguishes them without reading the whole file.
    const keyed =
      same &&
      (saved?.backend === "keyed" ||
        (!saved?.backend &&
          last >= 0 &&
          !!(await this.host.storage?.get(["file-chunk", storeId, last]))));
    const opfs =
      this.host.opfs &&
      !keyed &&
      (await opfsChunks(this.host.opfs, storeId, manifest.chunk, extent));
    if (count && !keyed && !opfs) {
      have.fill(0);
      count = 0;
    }
    const entry: Incoming = {
      storeId,
      manifest,
      have,
      backend: opfs ? "opfs" : "keyed",
      count,
      prefix: firstMissing(have, 0, manifest.chunks),
      store: opfs || keyedChunks(storeId, this.host.storage),
      // Older versions saved a receipt alongside the bitmap before handoff.
      complete: !!saved?.complete && !saved.have && same,
      receipt: same ? saved?.receipt : undefined,
    };
    this.files.set(storeId, entry);
    return entry;
  }
  private inventory(entry: Incoming, index?: number): SavedFile {
    const have = Uint8Array.from(entry.have);
    if (index !== undefined) have[index >> 3] |= 1 << (index & 7);
    return {
      manifest: entry.manifest,
      backend: entry.backend,
      have,
      at: Date.now(),
    };
  }
  private async commit(entry: Incoming) {
    await entry.store.commit();
    await this.host.storage?.put(
      ["file-in", entry.storeId],
      this.inventory(entry),
    );
  }

  private async serial(id: string, run: () => Promise<void>) {
    const task = (this.writing.get(id) ?? Promise.resolve()).then(run);
    const kept = task.catch(() => {});
    this.writing.set(id, kept);
    try {
      await task;
    } finally {
      if (this.writing.get(id) === kept) this.writing.delete(id);
    }
  }

  /** A manifest sealed to this member by `sealer` under `key`. */
  async manifest(
    sealer: string,
    envelope: string,
    key: GroupContentKey,
    plain: Uint8Array,
  ) {
    const decoded = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(plain),
    );
    // The hint belongs only to the envelope delivered by the authenticated author.
    // Forwarded manifests carry only the signed fields.
    const { swarm, ...signed } = decoded;
    const manifest = await verifyFileManifest(signed, this.host.anchor());
    if (!(await this.host.authorOf(manifest)))
      throw Error("The file's author is not in its room.");
    const storeId = await fileStoreId(manifest.author, manifest.file);
    return this.serial(storeId, async () => {
      const finished = this.done.get(storeId);
      if (finished && finished.manifest.root === manifest.root) {
        await this.sendReceipt(finished.manifest, finished.receipt);
        return;
      }
      const entry = await this.incoming(manifest);
      this.keys.set(sealer + "/" + envelope, {
        file: storeId,
        key,
        sealer,
        envelope,
        pending: [],
        ...(this.host.forward &&
          sealer === manifest.author &&
          Array.isArray(swarm) &&
          swarm.length >= 2 &&
          swarm.length <= 8 &&
          new Set(swarm).size === swarm.length &&
          swarm.every(
            (x) => typeof x === "string" && /^[0-9a-f]{128}$/.test(x),
          ) && { cohort: swarm }),
      });
      if (entry.complete && entry.receipt) {
        this.forgetFile(entry);
        await this.sendReceipt(entry.manifest, entry.receipt);
        return;
      }
      if (entry.count === manifest.chunks) return this.finish(entry);
      const missing = ranges(entry.have, manifest.chunks, false);
      await this.host.send(sealer, {
        kind: "group-file-have",
        from: this.host.self,
        to: sealer,
        envelope,
        missing,
        token: (
          await key.receipt(tokenData("have", envelope, missing))
        ).toHex(),
      });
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
    const entry = this.files.get(slot.file);
    if (!entry) throw Error("This file is complete.");
    // Refused unopened. An honest sender is never this far ahead: it stays
    // within AHEAD of its first chunk not acknowledged, and every chunk
    // below that one was acknowledged, so is held here, so is below `prefix`.
    if (index >= entry.prefix + AHEAD)
      throw Error("The chunk is too far ahead of those received.");
    const plain = await slot.key.open(index + 1, body);
    const chunk = await verifyChunk(entry.manifest, index, plain);
    // One write at a time per file, in arrival order.
    await this.serial(slot.file, async () => {
      if (entry.complete) return;
      // It filled a gap: a sender at its reach waits on it, so it is
      // acknowledged at once.
      let filled = false;
      if (!held(entry.have, index)) {
        await entry.store.put(index, chunk, () => this.inventory(entry, index));
        if (
          slot.cohort &&
          this.host.forward &&
          slot.cohort[index % slot.cohort.length] ===
            (await memberDigest(entry.manifest.anchor, this.host.self)).hex
        ) {
          await this.host
            .forward(entry.manifest, slot.cohort, index, plain)
            .catch(() => {});
        }
        // Tell the author's independent per-recipient window about a verified
        // seed delivery; otherwise it would resend the same chunk on timeout.
        if (sealer !== entry.manifest.author) {
          const authorKey = [...this.keys.values()].find(
            (k) => k.file === slot.file && k.sealer === entry.manifest.author,
          );
          if (authorKey) {
            const got = [[index, index + 1]],
              envelope = authorKey.envelope;
            await this.host
              .send(entry.manifest.author, {
                kind: "group-file-ack",
                from: this.host.self,
                to: entry.manifest.author,
                envelope,
                got,
                token: (
                  await authorKey.key.receipt(tokenData("ack", envelope, got))
                ).toHex(),
              })
              .catch(() => {});
          }
        }
        entry.have[index >> 3] |= 1 << (index & 7);
        entry.count++;
        const from = entry.prefix;
        entry.prefix = firstMissing(
          entry.have,
          entry.prefix,
          entry.manifest.chunks,
        );
        filled = entry.prefix > from + 1;
        if (entry.store.due()) await this.commit(entry);
      }
      slot.pending.push(index);
      const last = entry.count === entry.manifest.chunks;
      if (slot.pending.length >= ACK_EVERY || last || filled) {
        const got = ackRanges(slot.pending);
        slot.pending = [];
        await this.host.send(sealer, {
          kind: "group-file-ack",
          from: this.host.self,
          to: sealer,
          envelope,
          got,
          token: (
            await slot.key.receipt(tokenData("ack", envelope, got))
          ).toHex(),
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
  }

  private async finish(entry: Incoming) {
    await this.commit(entry);
    const file = await entry.store.file(entry.manifest);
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
    const receipt = await this.host.signer.sign(
      fileReceiptBytes(this.host.anchor(), entry.manifest, this.host.self),
    );
    await this.host.storage?.put(["file-in", entry.storeId], {
      manifest: entry.manifest,
      complete: true,
      receipt,
      at: Date.now(),
    } satisfies SavedFile);
    entry.complete = true;
    entry.receipt = receipt;
    this.forgetFile(entry);
    await entry.store.drop();
    await this.sendReceipt(entry.manifest, entry.receipt);
  }
  private forgetFile(entry: Incoming) {
    this.files.delete(entry.storeId);
    for (const [name, slot] of this.keys)
      if (slot.file === entry.storeId) this.keys.delete(name);
    this.done.set(entry.storeId, {
      manifest: entry.manifest,
      receipt: entry.receipt!,
    });
    if (this.done.size > DONE_KEPT)
      this.done.delete(this.done.keys().next().value!);
  }
  private sendReceipt(manifest: FileManifest, receipt: string) {
    return this.host.send(manifest.author, {
      kind: "group-file-receipt",
      from: this.host.self,
      to: manifest.author,
      file: manifest.file,
      root: manifest.root,
      signature: receipt,
    });
  }
  /**
   * At start: the files still being received (their store ids, for the
   * origin-private file system's cleanup), and saved receipts beyond the
   * newest few dropped. An incomplete file not written to for
   * INCOMPLETE_KEPT_MS is dropped with its stored chunks.
   */
  private async restore(): Promise<Set<string>> {
    const storage = this.host.storage;
    const keep = new Set<string>();
    if (!storage) return keep;
    const saved = await storage.list<SavedFile>("file-in");
    const complete: { id: string; at: number }[] = [];
    for (const record of saved) {
      if (!record?.manifest) continue;
      const id = await fileStoreId(
        record.manifest.author,
        record.manifest.file,
      );
      if (record.complete && !record.have)
        complete.push({ id, at: record.at ?? 0 });
      else if (Date.now() - (record.at ?? 0) < INCOMPLETE_KEPT_MS) keep.add(id);
      else {
        // Its file in the origin-private file system goes with the cleanup.
        await storage.drop("file-in", id).catch(() => {});
      }
    }
    // Older receivers could leave chunks without an inventory. A crash
    // after recording completion but before drop can also leave chunks.
    for (const id of await storage.fileChunkIds())
      if (!keep.has(id)) await storage.drop("file-chunk", id);
    complete.sort((a, b) => b.at - a.at);
    for (const old of complete.slice(DONE_KEPT))
      await storage.drop("file-in", old.id).catch(() => {});
    return keep;
  }
  /** The sealer reloaded or left: its envelopes open nothing now. */
  forget(sealer: string) {
    for (const [name, slot] of this.keys)
      if (slot.sealer === sealer) this.keys.delete(name);
  }
  /** Commit what was written, as before the page goes away. */
  async flush() {
    await Promise.all(
      [...this.files.values()].map((entry) =>
        this.serial(entry.storeId, async () => {
          if (!entry.complete) await this.commit(entry);
        }),
      ),
    );
  }
}
