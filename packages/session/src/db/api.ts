import type {
  WorkerMessages,
  WorkerMethodReturnTypes,
  IdentityDerivation,
  IdentityEd25519KeyMaterial,
  PurgeTargets,
} from "./types";
import {
  DATABASE_UPGRADE_BLOCKED,
  DatabaseUpgradeBlockedError,
  DatabaseWorkerError,
  STORAGE_FAILED,
  StorageFailedError,
  rebuildStorageFailure,
} from "./dbErrors";
import type { SerializedStorageFailure } from "./dbErrors";
import {
  readIdentityEd25519AtClientBoundary,
  wipeUnclaimedWorkerSecret,
  writeIdentityEd25519AtClientBoundary,
} from "./identityEd25519ClientBoundary";

/** The part of a Worker the database client uses. */
export interface DatabaseWorkerPort {
  postMessage(message: unknown, transfer: Transferable[]): void;
  onmessage: ((event: MessageEvent) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
  onmessageerror: ((event: MessageEvent) => void) | null;
}

// An error's class, cause and fields do not survive the worker boundary, so
// the worker sends a storage failure's parts as data and they are put back
// together here: `cause` is an Error with the browser's name and message, and
// `failures` names each file.
const typedWorkerError = (
  error: unknown,
  errorCode?: string,
  errorDetail?: SerializedStorageFailure,
): unknown =>
  errorCode === DATABASE_UPGRADE_BLOCKED
    ? new DatabaseUpgradeBlockedError()
    : errorCode === STORAGE_FAILED
      ? errorDetail
        ? rebuildStorageFailure(errorDetail)
        : new StorageFailedError(String(error))
      : error;

/**
 * What DatabaseWorkerError says when the worker cannot start: a page whose
 * Content-Security-Policy lacks `worker-src blob:` refuses the worker's
 * blob: URL (docs/getting-started.md), and nothing else a page commonly does
 * stops it.
 */
export const WORKER_START_FAILED =
  "p2party: the database worker could not start. Most likely the page's " +
  "Content-Security-Policy lacks worker-src blob:, which it must allow.";

/**
 * The request/reply client over the database worker. A pending call is only
 * drained by a reply carrying its id, so anything that kills the worker (a
 * module-load failure, a structured-clone failure posting a large chunk, an
 * OOM) would otherwise leave every in-flight call unsettled forever. After the
 * worker fails, every pending and every later call rejects at once with
 * DatabaseWorkerError; the worker is not restarted (the application reloads).
 */
export const createDatabaseClient = (
  worker: DatabaseWorkerPort,
  bundled: boolean,
) => {
  let msgId = 0;
  let failed: DatabaseWorkerError | undefined;
  // Whether the worker has replied to anything: once it has, it started.
  let started = false;
  const pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (reason?: unknown) => void }
  >();
  const rejectAllPending = (reason: Error): void => {
    const inFlight = [...pending.values()];
    pending.clear();
    for (const p of inFlight) p.reject(reason);
  };

  worker.onmessage = (e: MessageEvent) => {
    started = true;
    const { id, result, error, errorCode, errorDetail } = e.data as {
      id: number;
      result: unknown;
      error: unknown;
      errorCode?: string;
      errorDetail?: SerializedStorageFailure;
    };
    const p = pending.get(id);
    if (!p) {
      // A worker-wide error may already have rejected and removed this call.
      // Explicitly retire any late transferred identity secret instead of
      // leaving its lifetime to garbage collection.
      wipeUnclaimedWorkerSecret(result);
      return;
    }
    pending.delete(id);
    if (error) p.reject(typedWorkerError(error, errorCode, errorDetail));
    else p.resolve(result);
  };

  worker.onerror = (event: ErrorEvent) => {
    // A worker whose script could not be fetched or loaded (a
    // Content-Security-Policy that refuses its blob: URL) gets a plain error
    // event, with no message; an error the running worker throws carries
    // one.
    failed =
      !started && !event.message
        ? new DatabaseWorkerError(WORKER_START_FAILED, { cause: event })
        : new DatabaseWorkerError(
            `p2party: the database worker failed: ${event.message || "unknown error"}`,
            { cause: event.error ?? event },
          );
    rejectAllPending(failed);
  };

  worker.onmessageerror = () => {
    rejectAllPending(
      new DatabaseWorkerError(
        "p2party: a database worker message could not be deserialized",
      ),
    );
  };

  const call = (
    method: WorkerMessages["method"],
    args: readonly unknown[],
    transfer: Transferable[] = [],
  ): Promise<unknown> =>
    new Promise((resolve, reject) => {
      // An empty bundle builds a worker that never replies, so the call would
      // hang rather than fail. Say why instead of stalling the caller.
      if (!bundled) {
        reject(
          new DatabaseWorkerError(
            `p2party: cannot run "${method}" — the database worker bundle is ` +
              "missing (INDEXEDDB_WORKER_JS was not inlined at build time).",
          ),
        );
        return;
      }
      if (failed) {
        reject(failed);
        return;
      }
      const id = ++msgId;
      pending.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
      });
      try {
        worker.postMessage({ id, method, args }, transfer);
      } catch (error) {
        pending.delete(id);
        reject(error);
      }
    });

  return { call };
};

type DatabaseClient = ReturnType<typeof createDatabaseClient>;

// The worker starts on the first database call, not when the module loads,
// so the entry imports where there is no Worker (Node, a server-side render)
// and a page that never touches the identity starts no thread. Where none can
// start, each call rejects with DatabaseWorkerError.
let client: DatabaseClient | undefined;
const databaseClient = (): DatabaseClient => {
  if (client) return client;
  if (typeof Worker === "undefined")
    throw new DatabaseWorkerError(
      "The identity database runs in a Worker, and there is none here.",
    );
  const workerSrc = process.env.INDEXEDDB_WORKER_JS ?? "";
  const workerBlob = new Blob([workerSrc], {
    type: "application/javascript",
  });
  const workerUrl = URL.createObjectURL(workerBlob);
  let worker: Worker;
  try {
    worker = new Worker(workerUrl, { type: "module" });
  } catch (error) {
    // Each later call tries again with a new URL, so this one is let go.
    URL.revokeObjectURL(workerUrl);
    throw new DatabaseWorkerError(WORKER_START_FAILED, { cause: error });
  }
  client = createDatabaseClient(
    worker as unknown as DatabaseWorkerPort,
    workerSrc.length > 0,
  );
  return client;
};

/**
 * Test seam: send every database call to `port` (an in-process worker) until
 * the returned function is called. Not part of the package's public exports.
 */
export const useDatabaseWorkerForTests = (
  port: DatabaseWorkerPort,
): (() => void) => {
  const previous = client;
  client = createDatabaseClient(port, true);
  return () => {
    client = previous;
  };
};

// Async, so a worker that cannot start (no Worker here) rejects the call
// instead of throwing from it. The message is still posted synchronously.
const callWorkerOwned = async (
  method: WorkerMessages["method"],
  args: readonly unknown[],
  transfer: Transferable[] = [],
): Promise<unknown> => databaseClient().call(method, args, transfer);

function callWorker<M extends WorkerMessages["method"]>(
  method: M,
  ...args: Extract<WorkerMessages, { method: M }>["args"]
): Promise<WorkerMethodReturnTypes[M]> {
  return callWorkerOwned(method, args) as Promise<WorkerMethodReturnTypes[M]>;
}

// Ed25519 account identity, also WebCrypto-wrapped at rest (worker-side).
// Seed derivation stays in the configured main cryptography realm; the
// database worker never introduces a second implicit WASM/CDN dependency.
export const getIdentityEd25519 = () =>
  readIdentityEd25519AtClientBoundary(() => callWorker("getIdentityEd25519"));

export const setIdentityEd25519 = async (
  identity: IdentityEd25519KeyMaterial,
): Promise<bigint> => {
  return writeIdentityEd25519AtClientBoundary(
    identity,
    (ownedIdentity, transfer) =>
      callWorkerOwned("setIdentityEd25519", [ownedIdentity], transfer),
  );
};

export const deleteIdentityEd25519 = () => callWorker("deleteIdentityEd25519");

// Non-secret provenance of the account identity: only an identity derived from
// a recovery phrase can ever be exported as one. Null means "unknown" — no flag
// was recorded, or the recorded one describes a superseded account key — and
// callers must treat that as "not exportable".
export const getIdentityDerivation = (): Promise<IdentityDerivation | null> =>
  callWorker("getIdentityDerivation");

export const setIdentityDerivation = (derivation: IdentityDerivation) =>
  callWorker("setIdentityDerivation", derivation);

export const deleteIdentityDerivation = () =>
  callWorker("deleteIdentityDerivation");

/** Delete the identity database and the given databases and directories. */
export const deleteDB = (targets: PurgeTargets) =>
  callWorker("deleteDB", targets);
