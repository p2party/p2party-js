// The main entry's identity and purges, end to end through the real database
// worker in this process (fake-indexeddb, and the in-memory OPFS of
// tests/db/fakeOpfs.ts). Nothing here opens a connection: the purges are
// local only.
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { afterAll, beforeEach, describe, expect, test } from "bun:test";

import { fakeOpfs } from "./db/fakeOpfs";
import {
  GROUP_HANDOFF_KEY,
  INTRODUCTION_OPERATORS_KEY,
  LOOKUP_DIRECTORY_KEY,
  ROOM_FILES_DIRECTORY,
  ROOM_RELOAD_DATABASE,
} from "../src/room/browserStorage";

import type { DatabaseWorkerPort } from "../src/db/api";
import type { FakeOpfsHooks } from "./db/fakeOpfs";

const KAT_MNEMONIC =
  "adapt patrol eternal modify make run common noble salute lecture detail air";
const DERIVATION_TIMEOUT_MS = 60_000;

// Process-wide state this file changes, restored in afterAll.
const globals = globalThis as unknown as {
  indexedDB: IDBFactory;
  postMessage?: unknown;
  onmessage?: (event: MessageEvent) => Promise<void>;
};
const indexedDBBefore = globals.indexedDB;
const descriptors = Object.fromEntries(
  ["postMessage", "navigator", "localStorage", "sessionStorage"].map((name) => [
    name,
    Object.getOwnPropertyDescriptor(globalThis, name),
  ]),
);

// The worker in this process: a port that hands each request to its
// onmessage, and its replies (postMessage) back to the database client.
await import("../src/db/db.worker");
const worker = globals.onmessage;
const port: DatabaseWorkerPort = {
  postMessage: (message: unknown) => {
    void worker!({ data: structuredClone(message) } as MessageEvent);
  },
  onmessage: null,
  onerror: null,
  onmessageerror: null,
};
globals.postMessage = (reply: unknown) => {
  port.onmessage?.({ data: structuredClone(reply) } as MessageEvent);
};
const db = await import("../src/db/api");
const restoreClient = db.useDatabaseWorkerForTests(port);
const { default: p2party, StorageFailedError } = await import("../src/index");

const installOpfs = (
  files: Map<string, Uint8Array>,
  hooks: FakeOpfsHooks = {},
) => {
  const { storage, stats } = fakeOpfs(files, {}, hooks);
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { storage },
  });
  return stats;
};

// A page's localStorage or sessionStorage, over a Map.
const pageStorage = (rows: Map<string, string>): Storage =>
  ({
    get length() {
      return rows.size;
    },
    key: (index: number) => [...rows.keys()][index] ?? null,
    getItem: (key: string) => rows.get(key) ?? null,
    setItem: (key: string, value: string) => void rows.set(key, value),
    removeItem: (key: string) => void rows.delete(key),
    clear: () => rows.clear(),
  }) as Storage;
let local = new Map<string, string>();
let session = new Map<string, string>();

beforeEach(() => {
  globals.indexedDB = new IDBFactory();
  installOpfs(new Map());
  local = new Map();
  session = new Map();
  for (const [name, rows] of [
    ["localStorage", local],
    ["sessionStorage", session],
  ] as const)
    Object.defineProperty(globalThis, name, {
      configurable: true,
      value: pageStorage(rows),
    });
});

afterAll(() => {
  restoreClient();
  globals.indexedDB = indexedDBBefore;
  for (const [name, descriptor] of Object.entries(descriptors))
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else delete (globalThis as Record<string, unknown>)[name];
});

describe("the account identity, kept and purged locally", () => {
  test(
    "a restored identity is stored, and purgeIdentity deletes it",
    async () => {
      expect(await p2party.getIdentityBackupStatus()).toEqual({
        publicKey: "",
        derivation: null,
      });
      const { publicKey } =
        await p2party.restoreIdentityFromMnemonic(KAT_MNEMONIC);
      expect(await p2party.getIdentityBackupStatus()).toEqual({
        publicKey,
        derivation: "mnemonic",
      });

      expect(await p2party.purgeIdentity()).toBeUndefined();
      expect(await p2party.getIdentityBackupStatus()).toEqual({
        publicKey: "",
        derivation: null,
      });
    },
    DERIVATION_TIMEOUT_MS,
  );

  test(
    "purge deletes the identity and the database",
    async () => {
      await p2party.restoreIdentityFromMnemonic(KAT_MNEMONIC);
      expect(await p2party.purge()).toBeUndefined();
      expect(await p2party.getIdentityBackupStatus()).toEqual({
        publicKey: "",
        derivation: null,
      });
    },
    DERIVATION_TIMEOUT_MS,
  );

  test(
    "purge removes everything the library stores, and nothing of the page's",
    async () => {
      await p2party.restoreIdentityFromMnemonic(KAT_MNEMONIC);
      const files = installOpfs(new Map([["a-room", Uint8Array.of(1, 2, 3)]]));
      await new Promise<void>((resolve, reject) => {
        const req = indexedDB.open(ROOM_RELOAD_DATABASE, 1);
        req.onupgradeneeded = () => {
          req.result.createObjectStore("vault");
        };
        req.onsuccess = () => {
          req.result.close();
          resolve();
        };
        req.onerror = () => reject(req.error);
      });
      const roomHex = "ab".repeat(32);
      for (const key of [
        LOOKUP_DIRECTORY_KEY,
        INTRODUCTION_OPERATORS_KEY,
        "publicKey",
        "secretKey",
        "peerId",
        "challengeId",
        "challenge",
        "signature",
        `${roomHex}-onlyConnectWithKnownPeers`,
        "the-page's-own",
      ])
        local.set(key, "1");
      for (const key of [
        GROUP_HANDOFF_KEY,
        "p2party.groupReload.v3",
        "p2party.roomReload.v1",
        "the-page's-own",
      ])
        session.set(key, "1");

      expect(await p2party.purge()).toBeUndefined();

      expect(files.list()).toEqual([]);
      expect(
        (await indexedDB.databases()).map((database) => database.name),
      ).toEqual([]);
      expect([...local.keys()]).toEqual(["the-page's-own"]);
      expect([...session.keys()]).toEqual(["the-page's-own"]);
      expect(await p2party.getIdentityBackupStatus()).toEqual({
        publicKey: "",
        derivation: null,
      });
    },
    DERIVATION_TIMEOUT_MS,
  );

  test("a received file the browser will not remove rejects with StorageFailedError", async () => {
    installOpfs(new Map([["leftover", Uint8Array.of(1)]]), {
      onRemove: () => {
        throw new DOMException("refused", "NoModificationAllowedError");
      },
    });
    const failure = await p2party.purge().then(
      () => undefined,
      (error: unknown) => error,
    );
    expect(failure).toBeInstanceOf(StorageFailedError);
    expect(
      (failure as InstanceType<typeof StorageFailedError>).failures.map(
        (left) => left.path,
      ),
    ).toEqual([`${ROOM_FILES_DIRECTORY}/leftover`]);
  });
});
