// The schema, exercised against fake-indexeddb so they run under
// `bun test` without a real browser.
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";

import { afterEach, beforeEach, describe, expect, test } from "bun:test";

import { dbName, dbVersion, getDB, META_KEYS } from "../../../src/session/db/getDB";
import { DatabaseUpgradeBlockedError } from "../../../src/session/db/dbErrors";

// Every test gets a pristine, empty IndexedDB environment so the fixed
// `dbName` ("p2party") never leaks state between tests.
beforeEach(() => {
  (globalThis as { indexedDB: IDBFactory }).indexedDB = new IDBFactory();
});

let openDbs: IDBDatabase[] = [];
afterEach(() => {
  for (const db of openDbs) db.close();
  openDbs = [];
});

describe("getDB — schema 27, the identity store only", () => {
  test("dbVersion is 27", () => {
    expect(dbVersion).toBe(27);
  });

  test("a fresh database has the meta store and nothing else", async () => {
    const db = await getDB();
    openDbs.push(db as unknown as IDBDatabase);
    expect([...db.objectStoreNames]).toEqual(["meta"]);
  });

  test("meta store is an out-of-line (keyPath-less) store that round-trips by explicit key", async () => {
    const db = await getDB();
    openDbs.push(db as unknown as IDBDatabase);

    const tx = db.transaction("meta");
    expect(tx.objectStore("meta").keyPath).toBeNull();
    await tx.done;

    // The real value is a non-extractable CryptoKey; here we only prove the
    // store is out-of-line and round-trips arbitrary values by key.
    const fakeKey = { alg: "AES-GCM" } as unknown as CryptoKey;
    await db.put("meta", fakeKey, "ratchetWrapKey");
    const value = await db.get("meta", "ratchetWrapKey");
    expect(value).toEqual(fakeKey);
  });

  // A database as releases before this one left it: stores of the named
  // rooms beside `meta`, and rows in `meta` the identity does not use.
  const openOlder = (version: number, meta: Record<string, unknown>) =>
    new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(dbName, version);
      req.onupgradeneeded = () => {
        const db = req.result;
        db.createObjectStore("messageData", { keyPath: "merkleRoot" }).put({
          merkleRoot: "a".repeat(128),
        });
        db.createObjectStore("chunks", { keyPath: "merkleRoot" });
        const rows = db.createObjectStore("meta");
        for (const [key, value] of Object.entries(meta)) rows.put(value, key);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });

  test("an older database keeps the identity's rows and nothing else", async () => {
    const pub = new Uint8Array(32).fill(7).buffer;
    const wrappedSecret = new Uint8Array(12 + 64 + 16).fill(9).buffer;
    const kept = {
      [META_KEYS.wrapKey]: { alg: "AES-GCM" },
      [META_KEYS.identity]: {
        version: 1,
        pub,
        wrappedSecret,
        recordRevision: 3n,
      },
      [META_KEYS.identityRevision]: { version: 1, lastRevision: 3n },
      [META_KEYS.derivation]: {
        version: 1,
        derivation: "mnemonic",
        boundPub: pub,
      },
    };
    (
      await openOlder(26, {
        ...kept,
        identityX25519: { pub: new ArrayBuffer(32) },
        "pinAttempts:v3:room": { failures: 1 },
      })
    ).close();

    const db = await getDB();
    openDbs.push(db as unknown as IDBDatabase);
    expect(db.version).toBe(27);
    expect([...db.objectStoreNames]).toEqual(["meta"]);
    expect((await db.getAllKeys("meta")).sort()).toEqual(
      Object.keys(kept).sort(),
    );
    for (const [key, value] of Object.entries(kept))
      expect(await db.get("meta", key)).toEqual(value as never);
  });

  test("an unversioned identity record becomes revision 1", async () => {
    const pub = new Uint8Array(32).fill(7).buffer;
    const wrappedSecret = new Uint8Array(12 + 64 + 16).fill(9).buffer;
    (
      await openOlder(20, { [META_KEYS.identity]: { pub, wrappedSecret } })
    ).close();

    const db = await getDB();
    openDbs.push(db as unknown as IDBDatabase);
    expect(await db.get("meta", META_KEYS.identity)).toEqual({
      version: 1,
      pub,
      wrappedSecret,
      recordRevision: 1n,
    });
    expect(await db.get("meta", META_KEYS.identityRevision)).toEqual({
      version: 1,
      lastRevision: 1n,
    });
  });

  test("an unversioned record beside a revision is left for the reader to refuse", async () => {
    const record = {
      pub: new ArrayBuffer(32),
      wrappedSecret: new ArrayBuffer(12 + 64 + 16),
    };
    const revision = { version: 1, lastRevision: 4n };
    (
      await openOlder(26, {
        [META_KEYS.identity]: record,
        [META_KEYS.identityRevision]: revision,
      })
    ).close();

    const db = await getDB();
    openDbs.push(db as unknown as IDBDatabase);
    expect(await db.get("meta", META_KEYS.identity)).toEqual(record as never);
    expect(await db.get("meta", META_KEYS.identityRevision)).toEqual(
      revision as never,
    );
  });

  test("a database with no meta store gets an empty one", async () => {
    (
      await new Promise<IDBDatabase>((resolve, reject) => {
        const req = indexedDB.open(dbName, 10);
        req.onupgradeneeded = () => {
          req.result.createObjectStore("messageData");
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      })
    ).close();

    const db = await getDB();
    openDbs.push(db as unknown as IDBDatabase);
    expect([...db.objectStoreNames]).toEqual(["meta"]);
    expect(await db.getAllKeys("meta")).toEqual([]);
  });
});

// While a blocked upgrade is still pending, an open fails at once. Open again
// each turn of the event loop until one succeeds: turns and not time, since
// the pending upgrade ends by queued work. One that never ends fails the test
// at the runner's timeout.
const openOnceUnblocked = async (): Promise<
  Awaited<ReturnType<typeof getDB>>
> => {
  for (;;) {
    const db = await getDB().catch(() => undefined);
    if (db) return db;
    await new Promise((resolve) => setImmediate(resolve));
  }
};

describe("getDB — connections never block or hang an upgrade", () => {
  test("a connection closes on versionchange", async () => {
    const db = await getDB();
    // A newer tab of this site upgrades while this connection is open.
    const outcome = await new Promise<string>((resolve, reject) => {
      const req = indexedDB.open(dbName, dbVersion + 1);
      req.onblocked = () => resolve("blocked");
      req.onsuccess = () => {
        req.result.close();
        resolve("upgraded");
      };
      req.onerror = () => reject(req.error);
    });
    expect(outcome).toBe("upgraded");
    // This side's connection is closed, not left to block the other tab.
    expect(() => db.transaction("meta")).toThrow();
  });

  test("a blocked upgrade fails with a typed error instead of hanging", async () => {
    // An older tab keeps a connection open and ignores versionchange.
    const old = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(dbName, 20);
      req.onupgradeneeded = () => {
        req.result.createObjectStore("meta");
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });

    await expect(getDB()).rejects.toBeInstanceOf(DatabaseUpgradeBlockedError);
    // While that upgrade is pending, every open fails at once too.
    await expect(getDB()).rejects.toMatchObject({
      code: "database-upgrade-blocked",
    });

    // Once the old tab goes, the pending upgrade completes and opens work.
    old.close();
    const db = await openOnceUnblocked();
    expect(db.version).toBe(dbVersion);
    db.close();
  });

  // An older tab that keeps a connection open and ignores versionchange.
  const openOldTab = () =>
    new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(dbName, 20);
      req.onupgradeneeded = () => {
        req.result.createObjectStore("meta");
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });

  test("concurrent opens during a blocked upgrade all fail with the typed error", async () => {
    const old = await openOldTab();
    // Concurrent calls are normal in the worker: none may hang.
    const results = await Promise.allSettled([getDB(), getDB(), getDB()]);
    expect(results.map((result) => result.status)).toEqual([
      "rejected",
      "rejected",
      "rejected",
    ]);
    for (const result of results)
      expect((result as PromiseRejectedResult).reason).toBeInstanceOf(
        DatabaseUpgradeBlockedError,
      );
    old.close();
  });

  test("an open requested as the upgrade is found blocked fails at once", async () => {
    // Earlier tests' blocked opens settle first (opens fail at once until
    // they have); wait for that on a scratch database.
    const factoryUnderTest = indexedDB;
    (globalThis as { indexedDB: IDBFactory }).indexedDB = new IDBFactory();
    (await openOnceUnblocked()).close();
    (globalThis as { indexedDB: IDBFactory }).indexedDB = factoryUnderTest;
    const old = await openOldTab();
    // Request one more open at the moment `blocked` fires, after getDB's own
    // handler has run and before the rejection it caused has landed.
    const factory = indexedDB;
    const open = factory.open.bind(factory);
    let late: Promise<unknown> | undefined;
    factory.open = ((...args: Parameters<IDBFactory["open"]>) => {
      const request = open(...args);
      // Right behind getDB's own `blocked` listener.
      const add = request.addEventListener.bind(request);
      request.addEventListener = ((
        type: string,
        listener: EventListenerOrEventListenerObject,
        options?: boolean | AddEventListenerOptions,
      ) => {
        add(type, listener, options);
        if (type === "blocked")
          add("blocked", () => {
            late ??= getDB().then(
              () => "opened",
              (error: unknown) => error,
            );
          });
      }) as typeof request.addEventListener;
      return request;
    }) as IDBFactory["open"];
    try {
      await expect(getDB()).rejects.toBeInstanceOf(DatabaseUpgradeBlockedError);
      expect(late).toBeDefined();
      // The old tab is still open here: an open that waited for it instead
      // of failing never settles, and the test ends at the runner's timeout.
      expect(await late).toBeInstanceOf(DatabaseUpgradeBlockedError);
    } finally {
      factory.open = open;
      old.close();
    }
  });

  test("an open succeeds once the blocking tab has closed", async () => {
    const old = await openOldTab();
    await expect(getDB()).rejects.toBeInstanceOf(DatabaseUpgradeBlockedError);
    old.close();
    // The queued upgrade completes and is closed; then opens work again.
    const db = await openOnceUnblocked();
    expect(db.version).toBe(dbVersion);
    expect([...db.objectStoreNames]).toEqual(["meta"]);
    db.close();
  });
});
