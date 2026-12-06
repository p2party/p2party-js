/// <reference types="bun" />
/**
 * The durable half of the prototype store: `StorePersistencePort` over one
 * SQLite file (`bun:sqlite`, no new dependency).
 *
 * Windows store geometry — an ingress window, a size class, an ordinal — and
 * opaque object bytes, without a room identifier. Allocation records contain
 * public allocation keys and request hashes, and optional
 * experimental admission records additionally contain grant quota keys that
 * link that grant's allocations. These are private store metadata beyond the
 * finalized public chunks; the database does not establish participant anonymity.
 *
 * Two properties this file must not break:
 *
 * - **A finalized window is never lost.** Re-signing one window is a permanent
 *   fault proof against the store, and `lastFinalizedWindow()` is the only
 *   thing that stops `finalizeDue` from starting over. Hence `synchronous =
 *   FULL`: WAL's usual `NORMAL` can drop the last commits on power loss, and
 *   here that loss is not "a little data", it is the store equivocating.
 * - **No row aliases a caller's buffer.** Values cross this boundary as
 *   canonical bytes and are re-decoded on the way out, so the core's mutable
 *   working state and the stored state are never the same objects.
 *
 * `bun:sqlite` is imported here and nowhere else in the prototype, so nothing
 * a browser bundle can reach ever pulls a server-only module in.
 *
 * Status: PROTOTYPE. This is the `prototype-v2` route family, not a frozen
 * registry.
 */

import { Database } from "bun:sqlite";

import { PROTOTYPE_STORE_SQLITE_SCHEMA_VERSION } from "../../src/protocol/wire";
import { decodeCanonicalStrict, encodeCanonical } from "../../src/rendezvous/canonicalSchema";
import {
  publicChunkV1Schema,
  publicStoreCheckpointV1Schema,
} from "../../src/rendezvous/schemas";
import {
  decodePublicAllocationLeaseBodyV1,
  decodePublicAllocationLeaseV1,
  decodeStoreWitnessRecordV1,
  encodePublicAllocationLeaseBodyV1,
  encodePublicAllocationLeaseV1,
  encodeStoreWitnessRecordV1,
} from "../../src/rendezvous/storeWire";

import type { StoreWitnessRecordV1 } from "../../src/rendezvous/storeWire";
import type {
  PublicChunkV1,
  PublicStoreCheckpointV1,
} from "../../src/rendezvous/publicWindow";
import type {
  StoreFinalizedResponses,
  StorePersistencePort,
  StoreWindowState,
  StoreWitnessBounds,
  StoreWitnessInsertOutcome,
} from "./storePersistence";

export class StorePersistenceError extends Error {
  override readonly name = "StorePersistenceError";

  constructor(message: string) {
    super(`storeSqlite: ${message}`);
  }
}

const fail: (message: string) => never = (message) => {
  throw new StorePersistenceError(message);
};

/* ------------------------------------------------------------------ *
 * The hex codec
 *
 * Allocation snapshots, finalization and uncached reads encode or decode
 * a potentially multi-megabyte window document on the store event loop.
 * Open-slot appends store binary rows and bypass this codec.
 *
 * The validation is not optional and must survive any speed work. The store
 * signs what it serves, so a codec that quietly reads an unexpected character
 * as some byte turns a corrupt row into a wrong object under a real
 * signature. Hence the table below is `-1` everywhere except the sixteen
 * lowercase hex digits, and the `< 256` guard: an out-of-range typed-array
 * read yields `undefined`, and `undefined << 4` is `0` — the exact silent
 * mapping this refuses to have.
 * ------------------------------------------------------------------ */

const hexOf = (value: Uint8Array): string =>
  Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("hex");

const NIBBLE_OF_CHAR_CODE = ((): Int8Array => {
  const table = new Int8Array(256).fill(-1);
  for (let digit = 0; digit < 10; digit++) table[0x30 + digit] = digit;
  for (let letter = 0; letter < 6; letter++) table[0x61 + letter] = 10 + letter;
  return table;
})();

const bytesFrom = (value: string, field: string): Uint8Array => {
  if ((value.length & 1) !== 0) fail(`stored ${field} is not lowercase hex`);
  const output = new Uint8Array(value.length >>> 1);
  for (let index = 0; index < output.length; index++) {
    const highCode = value.charCodeAt(index * 2);
    const lowCode = value.charCodeAt(index * 2 + 1);
    const high = highCode < 256 ? NIBBLE_OF_CHAR_CODE[highCode] : -1;
    const low = lowCode < 256 ? NIBBLE_OF_CHAR_CODE[lowCode] : -1;
    if (high < 0 || low < 0) fail(`stored ${field} is not lowercase hex`);
    output[index] = (high << 4) | low;
  }
  return output;
};

/**
 * The JSON shape of the `state` blob.
 *
 * Every byte field is hex, and every structured field is the *canonical*
 * encoding of the value rather than a JSON transcription of its fields. That
 * is deliberate: a chunk and a checkpoint are objects the store has signed, so
 * round-tripping them through the same encoder the signature was computed over
 * is what guarantees a restarted store serves the identical bytes. A
 * hand-written field-by-field JSON form would silently drop any wire field
 * added later.
 */
interface StoredAllocationV1 {
  ordinal: number;
  leaseBody: string;
  lease: string;
  requestHash: string;
  admissionQuotaKey32?: string;
}

const quotaKeyFrom = (value: unknown): Uint8Array => {
  if (typeof value !== "string" || value.length !== 64)
    fail(
      "stored admission quota key must be exactly 32 bytes of lowercase hex",
    );
  return bytesFrom(value as string, "admission quota key");
};

const quotaKeyBytes = (value: Uint8Array): Uint8Array => {
  if (!(value instanceof Uint8Array) || value.length !== 32)
    fail("admission quota key must be exactly 32 bytes");
  return Uint8Array.from(value);
};

const quotaKeyHex = (value: Uint8Array): string => hexOf(quotaKeyBytes(value));

interface StoredSlotV1 {
  key: string;
  objectHash: string;
  object: string;
}

interface StoredChunkGroupV1 {
  sizeClass: number;
  chunks: string[];
}

interface StoredWindowDocumentV1 {
  version: 1;
  window: string;
  allocations: StoredAllocationV1[];
  slots: StoredSlotV1[];
  finalized: {
    checkpoint: string;
    chunks: StoredChunkGroupV1[];
  } | null;
}

const encodeChunk = (chunk: PublicChunkV1): string =>
  hexOf(encodeCanonical(publicChunkV1Schema, chunk));

const decodeChunk = (value: string): PublicChunkV1 =>
  decodeCanonicalStrict(
    publicChunkV1Schema,
    bytesFrom(value, "chunk"),
  ) as PublicChunkV1;

const encodeCheckpoint = (checkpoint: PublicStoreCheckpointV1): string =>
  hexOf(encodeCanonical(publicStoreCheckpointV1Schema, checkpoint));

const decodeCheckpoint = (value: string): PublicStoreCheckpointV1 =>
  decodeCanonicalStrict(
    publicStoreCheckpointV1Schema,
    bytesFrom(value, "checkpoint"),
  ) as PublicStoreCheckpointV1;

const toDocument = (state: StoreWindowState): StoredWindowDocumentV1 => ({
  version: 1,
  window: String(state.window),
  allocations: [...state.allocations].map(([ordinal, record]) => ({
    ordinal,
    leaseBody: hexOf(encodePublicAllocationLeaseBodyV1(record.leaseBody)),
    lease: hexOf(encodePublicAllocationLeaseV1(record.lease)),
    requestHash: hexOf(record.requestHash),
    ...(record.admissionQuotaKey32 === undefined
      ? {}
      : { admissionQuotaKey32: quotaKeyHex(record.admissionQuotaKey32) }),
  })),
  slots: [...state.slots].map(([key, slot]) => ({
    key,
    objectHash: hexOf(slot.objectHash),
    object: hexOf(slot.object),
  })),
  finalized:
    state.finalized === null
      ? null
      : {
          checkpoint: encodeCheckpoint(state.finalized.checkpoint),
          chunks: [...state.finalized.chunks].map(([sizeClass, chunks]) => ({
            sizeClass,
            chunks: chunks.map(encodeChunk),
          })),
        },
});

const fromDocument = (document: StoredWindowDocumentV1): StoreWindowState => {
  if (document.version !== 1)
    fail("unsupported stored window document version");
  return {
    window: BigInt(document.window),
    allocations: new Map(
      document.allocations.map((record) => [
        record.ordinal,
        {
          leaseBody: decodePublicAllocationLeaseBodyV1(
            bytesFrom(record.leaseBody, "lease body"),
          ),
          lease: decodePublicAllocationLeaseV1(
            bytesFrom(record.lease, "lease"),
          ),
          requestHash: bytesFrom(record.requestHash, "request hash"),
          ...(record.admissionQuotaKey32 === undefined
            ? {}
            : {
                admissionQuotaKey32: quotaKeyFrom(record.admissionQuotaKey32),
              }),
        },
      ]),
    ),
    slots: new Map(
      document.slots.map((slot) => [
        slot.key,
        {
          objectHash: bytesFrom(slot.objectHash, "object hash"),
          object: bytesFrom(slot.object, "object"),
        },
      ]),
    ),
    finalized:
      document.finalized === null
        ? null
        : {
            checkpoint: decodeCheckpoint(document.finalized.checkpoint),
            chunks: new Map(
              document.finalized.chunks.map((group) => [
                group.sizeClass,
                group.chunks.map(decodeChunk),
              ]),
            ),
          },
  };
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Tables, and why they are shaped this way.
 *
 * The window row holds a full snapshot of allocations, slot bindings and
 * finalization. Between snapshots, each accepted append inserts one binary
 * row in `open_slot`. A snapshot replaces the document and removes those
 * rows in one transaction. Reading both in one transaction recovers the
 * same state after restart. An indexed window number and separate finalized
 * flag let `lastFinalizedWindow()` skip decoding the document.
 *
 * `witness` makes the canonical record bytes half of the primary key, so
 * "idempotent on identical canonical bytes" is enforced by the database
 * rather than by a read-then-write the store would have to get right.
 * `witness_window` and `witness_quota` count what a window holds and what
 * each admission quota key added to it, so an insert checks its bounds with
 * two point lookups instead of reading the window's records. All three are
 * written in one transaction and deleted together by window.
 *
 * `meta` holds `chainStartIngressWindow`. The descriptor's validity interval
 * is anchored to the chain start so a restart re-derives byte-identical
 * descriptor bytes; if the chain start were re-chosen at each boot, every
 * checkpoint already signed would name a `descriptorHash` the running store no
 * longer serves, and a client would mark the store inert.
 *
 * `chunk_response` and `checkpoint_response` hold the exact response bodies a
 * finalized window is read back as. A finalized window is immutable, so those
 * bytes are fixed the instant it is signed, and serving them is one row lookup
 * instead of decoding a multi-megabyte document per request. They are a cache
 * in the only sense that matters here: **the window row remains the source of
 * truth**, a read falls back to it whenever a row is missing, and the sweep
 * deletes them with their window, in one transaction. The price is disk: they
 * hold the finalized objects a second time. At the pinned profile one window
 * measured 3,450,684 B in the `window` row (hex, and holding each object
 * twice: once bound to its slot, once inside the chunk it was finalized into)
 * against 1,377,756 B of response rows (raw, each object once), so +40 % per
 * window (`docs/rendezvous-latency-2026-09/stage-1-fixround-report.md`). A checkpoint
 * row carries the descriptor hash it was written under, so a process serving
 * another descriptor ignores the row rather than replaying it.
 *
 * `window` is a SQLite keyword (window functions), so it is quoted everywhere.
 */
const SCHEMA = `
CREATE TABLE IF NOT EXISTS "window" (
  "window" INTEGER PRIMARY KEY,
  finalized INTEGER NOT NULL,
  state BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS open_slot (
  "window" INTEGER NOT NULL,
  slot TEXT NOT NULL,
  hash BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 32),
  object BLOB NOT NULL CHECK(typeof(object) = 'blob'),
  PRIMARY KEY ("window", slot)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS witness (
  "window" INTEGER NOT NULL,
  record BLOB NOT NULL,
  PRIMARY KEY ("window", record)
);
CREATE TABLE IF NOT EXISTS witness_window (
  "window" INTEGER PRIMARY KEY,
  records INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS witness_quota (
  "window" INTEGER NOT NULL,
  quota_key BLOB NOT NULL,
  records INTEGER NOT NULL,
  PRIMARY KEY ("window", quota_key)
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chunk_response (
  "window" INTEGER NOT NULL,
  size_class INTEGER NOT NULL,
  chunk_index INTEGER NOT NULL,
  body BLOB NOT NULL,
  PRIMARY KEY ("window", size_class, chunk_index)
);
CREATE TABLE IF NOT EXISTS checkpoint_response (
  "window" INTEGER PRIMARY KEY,
  descriptor_hash BLOB NOT NULL,
  body BLOB NOT NULL
);
`;

/** The tables a window's rows live in, deleted together by the sweep. */
const WINDOW_TABLES = [
  '"window"',
  "open_slot",
  "chunk_response",
  "checkpoint_response",
];

/**
 * `PRAGMA user_version` of the schema above. Schema 0 (builds that left the
 * field unset) kept witness rows without the counts that bound them; schema 1
 * had no precomputed response tables. Schema 2 stored every open slot inside
 * the window document. Existing documents are also valid schema 3 snapshots.
 */
const STORE_SQLITE_SCHEMA_VERSION = PROTOTYPE_STORE_SQLITE_SCHEMA_VERSION;

export class SqliteStorePersistence implements StorePersistencePort {
  readonly #db: Database;

  constructor(path: string) {
    // `safeIntegers` is not a preference: an ingress window is a u64, and the
    // driver's default truncates integers to 52 bits. A silently shortened
    // window would make the store finalize the wrong one.
    this.#db = new Database(path, {
      create: true,
      readwrite: true,
      safeIntegers: true,
    });
    const version = Number(
      this.#db.query<{ user_version: bigint }, []>("PRAGMA user_version").get()
        ?.user_version ?? 0n,
    );
    if (version > STORE_SQLITE_SCHEMA_VERSION) {
      this.#db.close();
      fail(
        `the database was written by a newer build (schema ${String(version)}); this build reads schema ${String(STORE_SQLITE_SCHEMA_VERSION)}`,
      );
    }
    // WAL keeps a reader (a chunk GET) from blocking the finalizer's writes.
    this.#db.exec("PRAGMA journal_mode = WAL");
    // See the file header: losing a committed finalization is the store
    // equivocating, not merely losing data, so this stays FULL.
    this.#db.exec("PRAGMA synchronous = FULL");
    this.#db.transaction(() => {
      this.#db.exec(SCHEMA);
      if (version < STORE_SQLITE_SCHEMA_VERSION) {
        // Schema 0's witness rows have no counts, so no bound could be
        // enforced over them; they are unauthenticated hints, and discarding
        // them loses no part of the chain. Earlier snapshots already carry
        // their slots. New response and append tables start empty. All
        // existing window and metadata rows survive the upgrade.
        if (version < 1) this.#db.exec("DELETE FROM witness");
        this.#db.exec(
          `PRAGMA user_version = ${String(STORE_SQLITE_SCHEMA_VERSION)}`,
        );
      }
    })();
  }

  close(): void {
    this.#db.close();
  }

  /* ---------------------------------------------------------------- *
   * Windows
   * ---------------------------------------------------------------- */

  async loadWindow(window: bigint): Promise<StoreWindowState | null> {
    return this.#db.transaction(() => {
      const row = this.#db
        .query<{ state: Uint8Array }, [bigint]>(
          'SELECT state FROM "window" WHERE "window"=?',
        )
        .get(window);
      if (!row) return null;
      const state = fromDocument(
        JSON.parse(textDecoder.decode(row.state)) as StoredWindowDocumentV1,
      );
      if (!state.finalized) {
        const slots = this.#db
          .query<
            { slot: string; hash: Uint8Array; object: Uint8Array },
            [bigint]
          >('SELECT slot,hash,object FROM open_slot WHERE "window"=?')
          .all(window);
        for (const entry of slots) {
          if (state.slots.has(entry.slot))
            fail("duplicate slot in persisted open window");
          state.slots.set(entry.slot, {
            objectHash: entry.hash,
            object: entry.object,
          });
        }
      }
      return state;
    })();
  }

  async saveWindow(state: StoreWindowState, addedSlot?: string): Promise<void> {
    if (addedSlot !== undefined) {
      const slot = state.slots.get(addedSlot);
      if (state.finalized || !slot)
        return fail("expected a newly bound open slot");
      const inserted = this.#db
        .query(
          'INSERT INTO open_slot ("window",slot,hash,object) SELECT "window",?,?,? FROM "window" WHERE "window"=? AND finalized=0',
        )
        .run(addedSlot, slot.objectHash, slot.object, state.window);
      if (inserted.changes) return;
      // A missing window can start with a complete snapshot. Never reopen a
      // finalized one through this append path, even on a concurrent writer.
    }
    const blob = textEncoder.encode(JSON.stringify(toDocument(state)));
    this.#db.transaction(() => {
      const onConflict =
        addedSlot === undefined
          ? "DO UPDATE SET finalized=excluded.finalized,state=excluded.state"
          : "DO NOTHING";
      const saved = this.#db
        .query(
          `INSERT INTO "window" ("window",finalized,state) VALUES (?,?,?) ON CONFLICT("window") ${onConflict}`,
        )
        .run(state.window, state.finalized ? 1n : 0n, blob);
      if (!saved.changes) return fail("window already exists or is finalized");
      this.#db
        .query('DELETE FROM open_slot WHERE "window"=?')
        .run(state.window);
    })();
  }

  async lastFinalizedWindow(): Promise<bigint | null> {
    return (
      this.#db
        .query<{ latest: bigint | null }, []>(
          'SELECT MAX("window") AS latest FROM "window" WHERE finalized = 1',
        )
        .get()?.latest ?? null
    );
  }

  /** One transaction: a window row and the responses built from it go
   * together, so no reader meets a response for a window already gone. */
  async deleteWindowsBefore(window: bigint, limit: number): Promise<number> {
    return this.#db.transaction((): number => {
      const doomed = this.#db
        .query<{ window: bigint }, [bigint, number]>(
          'SELECT "window" FROM "window" WHERE "window" < ? ORDER BY "window" LIMIT ?',
        )
        .all(window, Math.max(0, limit));
      for (const { window: each } of doomed)
        for (const table of WINDOW_TABLES)
          this.#db
            .query<unknown, [bigint]>(`DELETE FROM ${table} WHERE "window" = ?`)
            .run(each);
      return doomed.length;
    })();
  }

  /* ---------------------------------------------------------------- *
   * Precomputed finalized responses
   *
   * One transaction, so a reader never meets a window whose checkpoint row
   * landed and whose chunk rows did not. `INSERT OR REPLACE` rather than a
   * plain insert: re-finalizing a window that never committed its state row
   * must overwrite these, not collide with them.
   * ---------------------------------------------------------------- */

  async saveFinalizedResponses(
    responses: StoreFinalizedResponses,
  ): Promise<void> {
    const chunk = this.#db.query<unknown, [bigint, bigint, bigint, Uint8Array]>(
      'INSERT OR REPLACE INTO chunk_response ("window", size_class,' +
        " chunk_index, body) VALUES (?, ?, ?, ?)",
    );
    const checkpoint = this.#db.query<
      unknown,
      [bigint, Uint8Array, Uint8Array]
    >(
      'INSERT OR REPLACE INTO checkpoint_response ("window", descriptor_hash,' +
        " body) VALUES (?, ?, ?)",
    );
    this.#db.transaction(() => {
      for (const entry of responses.chunks)
        chunk.run(
          responses.window,
          BigInt(entry.sizeClass),
          entry.chunkIndex,
          entry.body,
        );
      checkpoint.run(
        responses.window,
        responses.descriptorHash,
        responses.checkpoint,
      );
    })();
  }

  async loadChunkResponse(
    window: bigint,
    sizeClass: number,
    chunkIndex: bigint,
  ): Promise<Uint8Array | null> {
    return (
      this.#db
        .query<{ body: Uint8Array }, [bigint, bigint, bigint]>(
          'SELECT body FROM chunk_response WHERE "window" = ?' +
            " AND size_class = ? AND chunk_index = ?",
        )
        .get(window, BigInt(sizeClass), chunkIndex)?.body ?? null
    );
  }

  async loadCheckpointResponse(
    window: bigint,
    descriptorHash: Uint8Array,
  ): Promise<Uint8Array | null> {
    const row = this.#db
      .query<{ descriptor_hash: Uint8Array; body: Uint8Array }, [bigint]>(
        'SELECT descriptor_hash, body FROM checkpoint_response WHERE "window" = ?',
      )
      .get(window);
    if (row === null) return null;
    // A row written under another descriptor is not this store's answer: the
    // checkpoint response carries the descriptor, and replaying a stale one
    // would hide a configuration change behind a self-consistent pair.
    if (
      row.descriptor_hash.length !== descriptorHash.length ||
      !row.descriptor_hash.every(
        (byte, index) => byte === descriptorHash[index],
      )
    )
      return null;
    return row.body;
  }

  /* ---------------------------------------------------------------- *
   * Witness records
   * ---------------------------------------------------------------- */

  async loadWitnessRecords(window: bigint): Promise<StoreWitnessRecordV1[]> {
    // `rowid` order is arrival order, and the canonical array is a sequence
    // rather than a sorted set: reordering it would erase when each
    // observation was made.
    return this.#db
      .query<{ record: Uint8Array }, [bigint]>(
        'SELECT record FROM witness WHERE "window" = ? ORDER BY rowid',
      )
      .all(window)
      .map((row) => decodeStoreWitnessRecordV1(row.record));
  }

  async addWitnessRecord(
    record: StoreWitnessRecordV1,
    bounds: StoreWitnessBounds,
  ): Promise<StoreWitnessInsertOutcome> {
    const window = record.ingressWindow;
    const encoded = encodeStoreWitnessRecordV1(record);
    const quotaKey =
      bounds.quotaKey32 === null ? null : quotaKeyBytes(bounds.quotaKey32);
    return this.#db.transaction((): StoreWitnessInsertOutcome => {
      const present = this.#db
        .query<{ held: bigint }, [bigint, Uint8Array]>(
          'SELECT 1 AS held FROM witness WHERE "window" = ? AND record = ?',
        )
        .get(window, encoded);
      if (present !== null) return "present";
      const held =
        this.#db
          .query<{ records: bigint }, [bigint]>(
            'SELECT records FROM witness_window WHERE "window" = ?',
          )
          .get(window)?.records ?? 0n;
      if (held >= BigInt(bounds.maxRecordsPerWindow)) return "window-full";
      if (quotaKey !== null) {
        const charged =
          this.#db
            .query<{ records: bigint }, [bigint, Uint8Array]>(
              'SELECT records FROM witness_quota WHERE "window" = ? AND quota_key = ?',
            )
            .get(window, quotaKey)?.records ?? 0n;
        if (charged >= BigInt(bounds.maxRecordsPerQuotaKey))
          return "quota-full";
        this.#db
          .query<unknown, [bigint, Uint8Array]>(
            'INSERT INTO witness_quota ("window", quota_key, records) VALUES (?, ?, 1)' +
              ' ON CONFLICT("window", quota_key) DO UPDATE SET records = records + 1',
          )
          .run(window, quotaKey);
      }
      this.#db
        .query<unknown, [bigint, Uint8Array]>(
          'INSERT INTO witness ("window", record) VALUES (?, ?)',
        )
        .run(window, encoded);
      this.#db
        .query<unknown, [bigint]>(
          'INSERT INTO witness_window ("window", records) VALUES (?, 1)' +
            ' ON CONFLICT("window") DO UPDATE SET records = records + 1',
        )
        .run(window);
      return "added";
    })();
  }

  async deleteWitnessRecordsBefore(
    window: bigint,
    limit: number,
  ): Promise<number> {
    return this.#db.transaction((): number => {
      const doomed = this.#db
        .query<{ window: bigint }, [bigint, number]>(
          'SELECT "window" FROM witness_window WHERE "window" < ? ORDER BY "window" LIMIT ?',
        )
        .all(window, Math.max(0, limit));
      for (const { window: each } of doomed)
        for (const table of ["witness", "witness_quota", "witness_window"])
          this.#db
            .query<unknown, [bigint]>(`DELETE FROM ${table} WHERE "window" = ?`)
            .run(each);
      return doomed.length;
    })();
  }

  /* ---------------------------------------------------------------- *
   * Meta
   *
   * Synchronous because the entrypoint reads and writes these before the
   * store exists, and an async read there would only add a await to a
   * single-row lookup on a file this process has exclusive use of.
   * ---------------------------------------------------------------- */

  loadMeta(key: string): string | null {
    return (
      this.#db
        .query<{ value: string }, [string]>(
          "SELECT value FROM meta WHERE key = ?",
        )
        .get(key)?.value ?? null
    );
  }

  saveMeta(key: string, value: string): void {
    this.#db
      .query<unknown, [string, string]>(
        "INSERT INTO meta (key, value) VALUES (?, ?)" +
          " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
      .run(key, value);
  }
}
