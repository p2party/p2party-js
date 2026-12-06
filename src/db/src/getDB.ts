import { openDB, unwrap } from "idb";

import { DatabaseUpgradeBlockedError } from "../dbErrors";

import type { DBSchema, IDBPDatabase } from "idb";
import type {
  StoredIdentityEd25519,
  StoredIdentityEd25519Revision,
  StoredIdentityDerivation,
} from "../types";

export const dbName = "p2party";
/** 27 holds the account identity and nothing else. Upgrading an older
 * database keeps its identity rows and deletes everything else it had. */
export const dbVersion = 27;

/** The rows of `meta`, the only store, by key. */
export const META_KEYS = {
  /** The non-extractable AES-GCM key that wraps the identity secret. The
   * name is older than this use of it. */
  wrapKey: "ratchetWrapKey",
  /** The signing identity: StoredIdentityEd25519. */
  identity: "identityEd25519",
  /** Its revision high-water mark: StoredIdentityEd25519Revision. */
  identityRevision: "identityEd25519Revision",
  /** How it was made: StoredIdentityDerivation. */
  derivation: "identityDerivation",
} as const;

/** The version field of the identity and revision records. */
export const IDENTITY_ED25519_RECORD_VERSION = 1;

const keptMetaKeys: ReadonlySet<IDBValidKey> = new Set(
  Object.values(META_KEYS),
);

/** The identity record of releases before 0.14.5: no version, no revision. */
const isUnversionedIdentity = (
  value: unknown,
): value is { pub: ArrayBuffer; wrappedSecret: ArrayBuffer } => {
  if (typeof value !== "object" || value === null) return false;
  const keys = Reflect.ownKeys(value);
  const row = value as Record<string, unknown>;
  return (
    keys.length === 2 &&
    row.pub instanceof ArrayBuffer &&
    row.wrappedSecret instanceof ArrayBuffer
  );
};

/**
 * Schema 27 from an older database, in its upgrade transaction: every store
 * but `meta` is deleted, and so is every row of `meta` but the identity's.
 * An unversioned identity record becomes revision 1, as the reader of
 * releases 0.14.5 to 0.24.0-room.6 turned it on its first read. The wrap
 * key stays, so the identity's secret opens as before.
 */
function keepIdentityOnly(
  database: IDBDatabase,
  transaction: IDBTransaction,
): void {
  for (const name of Array.from(database.objectStoreNames))
    if (name !== "meta") database.deleteObjectStore(name);
  if (!database.objectStoreNames.contains("meta")) {
    database.createObjectStore("meta");
    return;
  }
  const meta = transaction.objectStore("meta");
  const rows = meta.openCursor();
  rows.onsuccess = () => {
    const cursor = rows.result;
    if (!cursor) return;
    if (!keptMetaKeys.has(cursor.key)) cursor.delete();
    cursor.continue();
  };
  const identity = meta.get(META_KEYS.identity);
  const revision = meta.get(META_KEYS.identityRevision);
  revision.onsuccess = () => {
    // A revision beside an unversioned record was never written by any
    // release; the reader reports that row as it finds it.
    if (
      !isUnversionedIdentity(identity.result) ||
      revision.result !== undefined
    )
      return;
    const { pub, wrappedSecret } = identity.result;
    meta.put(
      {
        version: IDENTITY_ED25519_RECORD_VERSION,
        pub,
        wrappedSecret,
        recordRevision: 1n,
      } satisfies StoredIdentityEd25519,
      META_KEYS.identity,
    );
    meta.put(
      {
        version: IDENTITY_ED25519_RECORD_VERSION,
        lastRevision: 1n,
      } satisfies StoredIdentityEd25519Revision,
      META_KEYS.identityRevision,
    );
  };
}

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
    upgrade(db, _oldVersion, _newVersion, transaction) {
      keepIdentityOnly(unwrap(db), unwrap(transaction));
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
