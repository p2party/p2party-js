// Bounds of the rendezvous store server.

export const PROTOTYPE_STORE_DEFAULT_RETENTION_WINDOWS = 256;
// One retention sweep deletes at most this many window rows, and as many
// witness windows; the entrypoint runs one per interval.
export const PROTOTYPE_STORE_SWEEP_BATCH_WINDOWS = 16;
export const PROTOTYPE_STORE_SWEEP_INTERVAL_MS = 1_000;
// Witness records one window holds from every caller together (the canonical
// cap of the records array), and new records one admission quota key may add.
export const PROTOTYPE_STORE_MAX_WITNESS_RECORDS_PER_WINDOW = 4_096;
export const PROTOTYPE_STORE_MAX_WITNESS_RECORDS_PER_QUOTA_KEY = 8;
// Units of work the store's mutation queue holds, queued and running. One
// window's honest work at the pinned profile is 8 allocations and 40 slot
// bindings; past the bound a request is answered 503 before it is queued.
export const PROTOTYPE_STORE_MAX_MUTATION_QUEUE_DEPTH = 64;
// `PRAGMA user_version` of the store's SQLite schema. 2 added the precomputed
// chunk and checkpoint response tables.
// Schema 3 journals newly bound open slots as binary rows until the next full snapshot.
export const PROTOTYPE_STORE_SQLITE_SCHEMA_VERSION = 3;
