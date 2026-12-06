/**
 * The purges of the identity database. `purgeIdentity` is exported by
 * `@p2party/session/identity`; `purgeStorage` by `@p2party/session/internal`,
 * for the packages that name stores of their own (`purge()` of
 * `@p2party/rooms`), not for an application.
 */
import {
  deleteDB,
  deleteIdentityDerivation,
  deleteIdentityEd25519,
} from "./db/api";
import { asStorageFailure } from "./db/dbErrors";
import type { PurgeTargets } from "./db/types";
import {
  runIdentityPurgeSettlement,
  runTerminalSettlement,
} from "./terminalSettlement";

// Identity swaps and purges run one at a time: a restore cannot write a key
// that a purge running beside it is deleting, nor the reverse.
let exclusive: Promise<unknown> = Promise.resolve();
export const runExclusive = <T>(operation: () => Promise<T>): Promise<T> => {
  const run = exclusive.then(operation, operation);
  exclusive = run.catch(() => undefined);
  return run;
};

/** The identity's deletion, in the order a purge runs it. */
const deleteIdentity = async () =>
  await runIdentityPurgeSettlement({
    deleteIdentityEd25519: () => deleteIdentityEd25519(),
    // Non-secret, but it describes the key just deleted: a surviving
    // "mnemonic" flag would tell the next identity it can be exported.
    deleteIdentityDerivation: () => deleteIdentityDerivation(),
  });

/**
 * Delete the stored identity alone: the signing key and the record of how
 * it was made. Everything else p2party stores stays: the identity
 * database's wrapping key, and what the rooms keep (`purge()` of
 * `@p2party/rooms` deletes all of it). Every step runs even when an earlier
 * one fails; the failures reject together.
 */
export const purgeIdentity = async (): Promise<void> =>
  await runExclusive(deleteIdentity);

/** A purge's targets as a caller passed them, or a TypeError. */
const readPurgeTargets = (targets: unknown): PurgeTargets => {
  const lists = targets as Partial<Record<keyof PurgeTargets, unknown>>;
  const names = (value: unknown) =>
    Array.isArray(value) && value.every((name) => typeof name === "string");
  if (
    typeof targets !== "object" ||
    targets === null ||
    !names(lists.databases) ||
    !names(lists.fileDirectories)
  )
    throw new TypeError(
      "p2party: purgeStorage needs the databases and directories to delete",
    );
  return targets as PurgeTargets;
};

/**
 * For a package that keeps stores of its own, not for an application:
 * delete the identity and its database, then exactly what the caller names,
 * the IndexedDB databases and origin-private directories of `targets` and
 * whatever `forget` removes from the page's storage. It knows no other
 * package's stores: an application that uses rooms calls `purge()` of
 * `@p2party/rooms`, which names the rooms'. Both arguments are required,
 * and nothing is deleted when one is missing or malformed (a TypeError).
 * Close the page's rooms first: a room still open keeps writing. A file the
 * browser refuses to remove makes this reject with one StorageFailedError
 * (`failures`: each file and the browser's error for it) after everything
 * else was done.
 */
export const purgeStorage = async (
  targets: PurgeTargets,
  forget: () => void,
): Promise<void> => {
  const named = readPurgeTargets(targets);
  if (typeof forget !== "function")
    throw new TypeError(
      "p2party: purgeStorage needs the function that forgets the page's rows",
    );
  try {
    await runExclusive(
      async () =>
        await runTerminalSettlement("Full purge did not fully settle", [
          deleteIdentity,
          () => deleteDB(named),
          () => forget(),
        ]),
    );
  } catch (error) {
    throw asStorageFailure(
      error,
      "p2party: the purge left received files on disk",
    );
  }
};
