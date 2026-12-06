// The main entry's identity and purges, end to end through the real database
// worker in this process (fake-indexeddb, and the in-memory OPFS of
// tests/db/fakeOpfs.ts). Nothing here opens a connection: the purges are
// local only.
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { afterAll, beforeEach, describe, expect, test } from "bun:test";

import { fakeOpfs } from "./db/fakeOpfs";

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
  ["postMessage", "navigator"].map((name) => [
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
  const { storage } = fakeOpfs(files, {}, hooks);
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { storage },
  });
};

beforeEach(() => {
  globals.indexedDB = new IDBFactory();
  installOpfs(new Map());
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
  });
});
