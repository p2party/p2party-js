import { sha512 } from "@p2party/crypto";
import type { GroupReload } from "./groupReload";
import { TEXT_BOARD_MAX_BYTES, type TextBoard } from "./textBoard";
import { OFFLINE_TEXT_MS } from "./offlineText";

type Bytes = Uint8Array<ArrayBuffer>;
type Copy = { cell: Bytes; expires: number };
export type StoredCopy = Copy & { confirmed: boolean[] };
const CACHE_BYTES = 8 * 1024 * 1024;
const CACHE_COUNT = 512;

/** Opt-in, bounded ciphertext storage in this room's reload vault. A helper
 * never requests a private address or gets any decryption credentials. */
export class VolunteerTexts {
  private cache = new Map<string, Copy>();
  private size = 0;
  private tail = Promise.resolve();
  private timer?: ReturnType<typeof setTimeout>;
  constructor(
    private vault: GroupReload,
    private signal: AbortSignal,
  ) {
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(this.timer);
        this.cache.clear();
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
      if (copy.expires <= Date.now()) {
        this.cache.delete(digest);
        this.size -= copy.cell.length;
        await this.vault.drop("text-copy", digest);
      } else next = Math.min(next, copy.expires);
    }
    if (Number.isFinite(next) && !this.signal.aborted)
      this.timer = setTimeout(
        () => this.run(() => this.prune()),
        next - Date.now(),
      );
  }
  private run(task: () => Promise<void>) {
    return (this.tail = this.tail.then(task).catch(() => {}));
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
      if (expires <= Date.now()) return this.vault.drop("text-copy", digest);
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
    });
  }
  async share(send: (copy: Copy) => Promise<void>) {
    await this.tail;
    for (const copy of [...this.cache.values()]) {
      this.signal.throwIfAborted();
      if (copy.expires > Date.now()) await send(copy);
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
          const rows = await this.board.read(this.cursor, this.signal);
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
