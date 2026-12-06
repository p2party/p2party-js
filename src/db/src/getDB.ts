import { openDB, unwrap } from "idb";

import { DatabaseUpgradeBlockedError } from "../dbErrors";

import type { DBSchema, IDBPDatabase } from "idb";
import type {
  StoredIdentityEd25519,
  StoredIdentityEd25519Revision,
  StoredIdentityDerivation,
} from "../types";

export const dbName = "p2party";
/** 27 holds the account identity and nothing else. An older database is not
 * migrated: its upgrade drops every store it had, identity included. */
export const dbVersion = 27;

export interface RepoSchema extends DBSchema {
  // Out-of-line rows: the non-extractable AES-GCM key that wraps the identity
  // secret (a live CryptoKey, never its bytes), the identity, its revision
  // high-water mark and how it was derived.
  meta: {
    value:
      | CryptoKey
      | StoredIdentityEd25519
      | StoredIdentityEd25519Revision
      | StoredIdentityDerivation;
    key: string;
  };
}

// Opens that have not settled yet. When one of them is blocked by an older
// tab, IndexedDB queues every other open behind it, so all of them fail at
// once rather than only the one that saw `blocked`.
interface UnsettledOpen {
  readonly reject: (error: DatabaseUpgradeBlockedError) => void;
  /** Failed as blocked, and counted in blockedOpensPending. */
  counted: boolean;
}
const unsettledOpens = new Set<UnsettledOpen>();
// Opens that failed as blocked but are still queued in IndexedDB. Each is
// counted the moment `blocked` fires, so an open requested before their
// rejections have landed fails at once too; each is closed when it finally
// succeeds. Until the last has, new opens fail at once.
let blockedOpensPending = 0;

/**
 * Open the database. The connection closes itself when another context asks
 * to upgrade, so a newer tab is never blocked by this one. When this version's
 * own upgrade is blocked by an older tab that keeps its connection open, the
 * open rejects with DatabaseUpgradeBlockedError instead of waiting.
 */
export async function getDB(): Promise<IDBPDatabase<RepoSchema>> {
  if (blockedOpensPending > 0) throw new DatabaseUpgradeBlockedError();
  let rejectBlocked!: (error: DatabaseUpgradeBlockedError) => void;
  const blocked = new Promise<never>((_resolve, reject) => {
    rejectBlocked = reject;
  });
  const pending: UnsettledOpen = { reject: rejectBlocked, counted: false };
  unsettledOpens.add(pending);
  const opening = openDB<RepoSchema>(dbName, dbVersion, {
    blocked() {
      for (const open of unsettledOpens) {
        if (open.counted) continue;
        open.counted = true;
        blockedOpensPending += 1;
        open.reject(new DatabaseUpgradeBlockedError());
      }
    },
    blocking(_currentVersion, _blockedVersion, event) {
      (event.target as IDBDatabase).close();
    },
    upgrade(db) {
      const database = unwrap(db);
      for (const name of Array.from(database.objectStoreNames))
        database.deleteObjectStore(name);
      database.createObjectStore("meta");
    },
  });
  let db: IDBPDatabase<RepoSchema>;
  try {
    db = await Promise.race([opening, blocked]);
  } catch (error) {
    if (pending.counted)
      void opening
        .then(
          (late) => late.close(),
          () => undefined,
        )
        .finally(() => {
          blockedOpensPending -= 1;
        });
    throw error;
  } finally {
    unsettledOpens.delete(pending);
  }
  // Opened before another open's `blocked` counted it: not pending after all.
  if (pending.counted) blockedOpensPending -= 1;
  return db;
}
