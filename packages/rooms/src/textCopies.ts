import { sha512 } from "@p2party/crypto";
import type { GroupReload } from "./groupReload";
import {
  TEXT_BOARD_MAX_BYTES,
  TextBoardError,
  type TextBoard,
} from "./textBoard";
import { OFFLINE_TEXT_MS } from "./offlineText";

type Bytes = Uint8Array<ArrayBuffer>;
type Copy = { cell: Bytes; expires: number };
export type StoredCopy = Copy & { confirmed: boolean[] };
const CACHE_BYTES = 8 * 1024 * 1024;
const CACHE_COUNT = 512;
const RETRY_MS = 15_000;
// Retry-After is a hint from a single host. Keep a floor on immediate
// retries and a ceiling on the delay a host can impose on a room.
function retryDelay(error: unknown) {
  const seconds =
    error instanceof TextBoardError ? error.retryAfterSeconds : undefined;
  return seconds === undefined
    ? RETRY_MS
    : Math.max(1, Math.min(300, seconds)) * 1000;
}

/** One store being full must not stall publication to another. Keep the
 * deadline across messages to avoid retrying once per waiting recipient. */
export class TextPostSchedule {
  private deadlines = new Map<TextBoard, number>();
  due(board: TextBoard) {
    return Date.now() >= (this.deadlines.get(board) ?? 0);
  }
  async post(board: TextBoard, cell: Bytes, signal: AbortSignal) {
    if (signal.aborted || !this.due(board)) return false;
    try {
      await board.post(cell, signal);
      this.deadlines.delete(board);
      return true;
    } catch (error) {
      this.deadlines.set(
        board,
        Date.now() + retryDelay(error) + Math.floor(Math.random() * 1000),
      );
      return false;
    }
  }
}
const commitmentOf = (cell: Bytes) => cell.subarray(0, 32).toHex();

type PendingAck = {
  proof: Bytes;
  expires: number;
  retryAt: number;
  backoff: number;
  waiting: Set<TextBoard>;
};
const ACK_BYTES = 8 + 32;

/** Persist proofs under the vault key before advancing a recipient's
 * public cursor. The board may see a duplicate after a reload or lost 204. */
export class TextCleanup {
  private pending = new Map<string, PendingAck>();
  private loaded = false;
  private dirty = false;
  private tail = Promise.resolve();
  private flushing?: Promise<void>;
  private boards: TextBoard[];
  constructor(
    boards: readonly TextBoard[],
    private vault: GroupReload,
    private signal: AbortSignal,
  ) {
    this.boards = boards.filter((board) => board.ack);
    signal.addEventListener(
      "abort",
      () => {
        for (const { proof } of this.pending.values()) proof.fill(0);
        this.pending.clear();
      },
      { once: true },
    );
  }
  private async restore() {
    const bytes = await this.vault.loadTextKey(["text-cleanup"]);
    try {
      this.signal.throwIfAborted();
      if (bytes) {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        for (let i = 0; i + ACK_BYTES <= bytes.length; i += ACK_BYTES) {
          const expires = Number(view.getBigUint64(i));
          const proof = bytes.slice(i + 8, i + ACK_BYTES);
          this.pending.set(proof.toHex(), {
            proof,
            expires,
            retryAt: 0,
            backoff: RETRY_MS,
            waiting: new Set(this.boards),
          });
        }
      }
      this.loaded = true;
    } finally {
      bytes?.fill(0);
    }
  }
  private async save() {
    if (!this.pending.size) {
      await this.vault.drop("offline-key", "text-cleanup");
    } else {
      const bytes = new Uint8Array(ACK_BYTES * this.pending.size);
      const view = new DataView(bytes.buffer);
      let i = 0;
      try {
        for (const { proof, expires } of this.pending.values()) {
          view.setBigUint64(i, BigInt(expires));
          bytes.set(proof, i + 8);
          i += ACK_BYTES;
        }
        await this.vault.saveTextKey(["text-cleanup"], bytes);
      } finally {
        bytes.fill(0);
      }
    }
    this.dirty = false;
  }
  // Serialize changes to the encrypted queue, never network requests.
  private update(edit?: () => void) {
    const done = this.tail.then(async () => {
      this.signal.throwIfAborted();
      if (!this.loaded) await this.restore();
      edit?.();
      for (const [id, job] of this.pending) {
        if (job.expires > Date.now() && job.waiting.size) continue;
        job.proof.fill(0);
        this.pending.delete(id);
        this.dirty = true;
      }
      if (this.dirty) await this.save();
    });
    this.tail = done.catch(() => {});
    return done;
  }
  async queue(proof: Bytes, expires: number) {
    if (!this.boards.length || expires <= Date.now()) return;
    if (
      !(proof instanceof Uint8Array) ||
      proof.length !== 32 ||
      !Number.isSafeInteger(expires) ||
      expires > Date.now() + OFFLINE_TEXT_MS + 60_000
    )
      throw Error("Invalid text cleanup proof.");
    const key = proof.toHex(),
      copy = proof.slice();
    await this.update(() => {
      if (this.pending.has(key)) return;
      this.pending.set(key, {
        proof: copy,
        expires,
        retryAt: 0,
        backoff: RETRY_MS,
        waiting: new Set(this.boards),
      });
      this.dirty = true;
    });
    void this.flush().catch(() => {});
  }
  async flush() {
    if (!this.boards.length || this.signal.aborted) return;
    this.flushing ??= this.drain().finally(() => {
      this.flushing = undefined;
    });
    return this.flushing;
  }
  private async drain() {
    await this.update();
    for (let batch = 0; batch < 4; batch++) {
      const jobs = [...this.pending.values()]
        .filter((job) => job.retryAt <= Date.now() && job.expires > Date.now())
        .slice(0, 8);
      if (!jobs.length) return;
      await Promise.all(
        jobs.flatMap((job) =>
          [...job.waiting].map(async (board) => {
            try {
              await board.ack!(job.proof.slice(), this.signal);
              job.waiting.delete(board);
            } catch {
              job.retryAt = Date.now() + job.backoff;
            }
          }),
        ),
      );
      // One replica can be missing an upload for the full lifetime.
      for (const job of jobs)
        job.backoff = Math.min(5 * 60_000, job.backoff * 2);
      await this.update();
    }
  }
}

/** Opt-in, bounded ciphertext storage in this room's reload vault. A helper
 * never requests a private address or gets any decryption credentials. */
export class VolunteerTexts {
  private cache = new Map<string, Copy>();
  private size = 0;
  private tail = Promise.resolve();
  private timer?: ReturnType<typeof setTimeout>;
  private retired = new Set<string>();
  private recent = new Set<string>();
  private cursors = new Map<TextBoard, bigint>();
  private syncing?: Promise<void>;
  private nextSync = 0;
  constructor(
    private vault: GroupReload,
    private signal: AbortSignal,
  ) {
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(this.timer);
        this.cache.clear();
        this.retired.clear();
        this.recent.clear();
        this.cursors.clear();
      },
      { once: true },
    );
  }
  async restore() {
    for (const copy of await this.vault.list<Copy>("text-copy"))
      await this.keep(copy, true);
  }
  private async prune() {
    clearTimeout(this.timer);
    let next = Infinity;
    for (const [digest, copy] of this.cache) {
      if (
        copy.expires <= Date.now() ||
        this.retired.has(commitmentOf(copy.cell))
      ) {
        await this.vault.drop("text-copy", digest);
        this.cache.delete(digest);
        this.size -= copy.cell.length;
      } else next = Math.min(next, copy.expires);
    }
    if (Number.isFinite(next) && !this.signal.aborted)
      this.timer = setTimeout(
        () => this.run(() => this.prune()).catch(() => {}),
        next - Date.now(),
      );
  }
  private run(task: () => Promise<void>) {
    const done = this.tail.then(task);
    this.tail = done.catch(() => {});
    return done;
  }
  private retire(key: string, set = this.retired) {
    // Bound the in-memory replay filter. On reload scan from the start
    // again, so a failed local delete never skips its public clearance.
    if (set.has(key)) return;
    if (set.size >= 4 * CACHE_COUNT) set.delete(set.values().next().value!);
    set.add(key);
  }
  async clear(commitment: Bytes) {
    if (commitment.length !== 32 || this.signal.aborted) return;
    this.retire(commitment.toHex());
    await this.run(() => this.prune());
  }
  async sync(boards: readonly TextBoard[], force = false) {
    await this.tail;
    if (this.syncing) return this.syncing;
    if (
      this.signal.aborted ||
      !this.cache.size ||
      (!force && this.nextSync > Date.now())
    )
      return;
    this.nextSync = Date.now() + RETRY_MS;
    this.syncing = this.run(() => this.prune())
      .then(() => Promise.allSettled(boards.map((board) => this.scan(board))))
      .then((results) => {
        for (const result of results)
          if (result.status === "rejected") throw result.reason;
      })
      .finally(() => {
        this.syncing = undefined;
      });
    return this.syncing;
  }
  private async scan(board: TextBoard) {
    if (!board.cleared) return;
    let after = this.cursors.get(board) ?? 0n;
    for (let page = 0; page < 32; page++) {
      this.signal.throwIfAborted();
      // An offline store cannot certify a deletion. Keep volunteer
      // pickup usable when both replicas are unavailable.
      const rows = await board.cleared(after, this.signal).catch(() => []);
      if (!rows.length) return;
      this.signal.throwIfAborted();
      const cleared = new Set<string>();
      for (const { commitment, cursor } of rows) {
        if (commitment.length !== 32 || cursor <= after)
          throw Error("Invalid text clearance.");
        cleared.add(commitment.toHex());
        after = cursor;
      }
      await this.run(async () => {
        // A live volunteer copy may arrive behind the public clearance.
        // Keep only a small recent window of unrelated commitments.
        for (const key of cleared) this.retire(key, this.recent);
        let changed = false;
        for (const { cell } of this.cache.values()) {
          const key = commitmentOf(cell);
          if (cleared.has(key)) {
            this.retire(key);
            changed = true;
          }
        }
        if (changed) await this.prune();
      });
      this.cursors.set(board, after);
    }
    // Bound work even if an operator never returns an empty page.
    this.nextSync = 0;
    throw Error("More text clearances pending.");
  }
  keep({ cell, expires }: Copy, restoring = false) {
    return this.run(async () => {
      if (
        !(cell instanceof Uint8Array) ||
        cell.length < 65 ||
        cell.length > TEXT_BOARD_MAX_BYTES ||
        !Number.isSafeInteger(expires) ||
        expires > Date.now() + OFFLINE_TEXT_MS + 60_000
      )
        return;
      const digest = (await sha512(cell)).toHex();
      this.signal.throwIfAborted();
      if (this.cache.has(digest)) return;
      const commitment = commitmentOf(cell);
      if (this.recent.has(commitment)) this.retire(commitment);
      if (expires <= Date.now() || this.retired.has(commitment))
        return this.vault.drop("text-copy", digest);
      if (
        this.cache.size >= CACHE_COUNT ||
        this.size + cell.length > CACHE_BYTES
      )
        return;
      const copy = { cell, expires };
      if (!restoring) await this.vault.put(["text-copy", digest], copy);
      this.signal.throwIfAborted();
      this.cache.set(digest, copy);
      this.size += cell.length;
      await this.prune();
    }).catch(() => {});
  }
  async share(send: (copy: Copy) => Promise<void>) {
    await this.tail;
    for (const [digest, copy] of [...this.cache]) {
      this.signal.throwIfAborted();
      if (
        this.cache.has(digest) &&
        copy.expires > Date.now() &&
        !this.retired.has(commitmentOf(copy.cell))
      )
        await send(copy);
    }
  }
}

/** Coalesce replica and volunteer replays before trying recipient keys.
 * Failed work is retriable and no digest goes back on the wire. */
export class TextInbox {
  private seen = new Map<string, Promise<void>>();
  constructor(private receive: (cell: Bytes) => Promise<void>) {}
  async accept(cell: Bytes) {
    const hash = (await sha512(cell)).toHex();
    const found = this.seen.get(hash);
    if (found) return found;
    if (this.seen.size >= 2048)
      this.seen.delete(this.seen.keys().next().value!);
    const opened = this.receive(cell).catch((cause: unknown) => {
      if (this.seen.get(hash) === opened) this.seen.delete(hash);
      throw cause;
    });
    this.seen.set(hash, opened);
    return opened;
  }
}

/** Each validator exposes the same public paging interface. Fetch ahead
 * independently of matches and retry failed applications locally. */
export class TextReader {
  private cursor = 0n;
  private busy = false;
  private retry: Bytes[] = [];
  private restored = false;
  private nextRead = 0;
  due() {
    return !this.busy && Date.now() >= this.nextRead;
  }
  constructor(
    private board: TextBoard,
    private signal: AbortSignal,
    private vault?: GroupReload,
  ) {}
  async scan(receive: (cell: Bytes) => Promise<void>) {
    if (this.busy) return;
    this.busy = true;
    this.nextRead = Date.now() + 15_000;
    const path = ["text-cursor", this.board.origin ?? ""];
    const vault = this.board.origin ? this.vault : undefined;
    try {
      if (!this.restored) {
        const saved = await vault?.get<bigint>(path).catch(() => undefined);
        if (typeof saved === "bigint" && saved > 0n && saved < 1n << 63n)
          this.cursor = saved;
        this.restored = true;
      }
      const before = this.cursor;
      let bytes = 0;
      const pending = this.retry;
      this.retry = [];
      let held = 0;
      const apply = async (cells: Bytes[]) => {
        for (let i = 0; i < cells.length; i += 8) {
          if (this.signal.aborted) return;
          await Promise.all(
            cells.slice(i, i + 8).map(async (cell) => {
              try {
                await receive(cell);
              } catch {
                if (
                  this.retry.length < 64 &&
                  held + cell.length <= 2 * 1024 * 1024
                ) {
                  this.retry.push(cell);
                  held += cell.length;
                }
              }
            }),
          );
        }
      };
      // Pipeline public reads with verification. Bound pages, queued bytes
      // and crypto concurrency even if a store never runs out of rows.
      let work = apply(pending);
      try {
        for (let page = 0; page < 32 && bytes < 4 * 1024 * 1024; page++) {
          this.signal.throwIfAborted();
          const rows = await this.board
            .read(this.cursor, this.signal)
            .catch((error: unknown) => {
              this.nextRead = Date.now() + retryDelay(error);
              throw error;
            });
          if (!rows.length) return;
          const cells = rows.map(({ cell }) => {
            bytes += cell.length;
            return cell;
          });
          this.cursor = rows[rows.length - 1].cursor;
          work = work.then(() => apply(cells));
        }
        // A nonempty final public page suggests a backlog. Continue at
        // the next scheduler tick instead of waiting a whole poll interval.
        this.nextRead = Date.now();
      } finally {
        await work;
        if (
          !this.signal.aborted &&
          !this.retry.length &&
          (before !== this.cursor || pending.length)
        )
          await vault?.put(path, this.cursor);
      }
    } finally {
      this.busy = false;
    }
  }
}
