// The identity entry's purges and the rooms' purge, end to end through the
// real database worker in this process (fake-indexeddb, and the in-memory
// OPFS of packages/session/tests/db/fakeOpfs.ts). Nothing here opens a
// connection: the purges are local only.
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { afterAll, beforeEach, describe, expect, test } from "bun:test";

import { fakeOpfs } from "../../session/tests/db/fakeOpfs";
import {
  GROUP_HANDOFF_KEY,
  INTRODUCTION_OPERATORS_KEY,
  LOOKUP_DIRECTORY_KEY,
  ROOM_FILES_DIRECTORY,
  ROOM_RELOAD_DATABASE,
  forgetStoredRows,
} from "../src/browserStorage";

import type { DatabaseWorkerPort } from "../../session/src/db/api";
import type { FakeOpfsHooks } from "../../session/tests/db/fakeOpfs";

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

// What a purge does to the page's storage, in order, while a test records:
// the requests to the database worker, the worker's OPFS and IndexedDB
// deletions, and the rows removed from localStorage and sessionStorage.
let trace: string[] | undefined;

// The worker in this process: a port that hands each request to its
// onmessage, and its replies (postMessage) back to the database client.
await import("../../session/src/db/db.worker");
const worker = globals.onmessage;
const port: DatabaseWorkerPort = {
  postMessage: (message: unknown) => {
    const { method, args } = message as { method: string; args: unknown[] };
    trace?.push(`worker ${method} ${JSON.stringify(args)}`);
    void worker!({ data: structuredClone(message) } as MessageEvent);
  },
  onmessage: null,
  onerror: null,
  onmessageerror: null,
};
globals.postMessage = (reply: unknown) => {
  port.onmessage?.({ data: structuredClone(reply) } as MessageEvent);
};
const db = await import("../../session/src/db/api");
const restoreClient = db.useDatabaseWorkerForTests(port);
const { p2party, StorageFailedError } =
  await import("../../session/src/identity");
const { purgeStorage } = await import("../../session/src/internal");
const { purge } = await import("../src/purge");

const installOpfs = (
  files: Map<string, Uint8Array>,
  hooks: FakeOpfsHooks = {},
) => {
  const { storage, stats } = fakeOpfs(
    files,
    {},
    {
      ...hooks,
      onRemove: (name, options) => {
        trace?.push(`opfs dir.removeEntry ${name} ${JSON.stringify(options)}`);
        hooks.onRemove?.(name, options);
      },
    },
  );
  type Root = Record<string, (...args: unknown[]) => Promise<unknown>>;
  const getDirectory = storage.getDirectory as () => Promise<Root>;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      storage: {
        ...storage,
        getDirectory: async (): Promise<Root> => {
          const root = await getDirectory();
          return {
            ...root,
            removeEntry: (name, options) => {
              trace?.push(
                `opfs root.removeEntry ${String(name)} ${JSON.stringify(options)}`,
              );
              return root.removeEntry(name, options);
            },
            getDirectoryHandle: (name, options) => {
              trace?.push(`opfs root.getDirectoryHandle ${String(name)}`);
              return root.getDirectoryHandle(name, options);
            },
          };
        },
      },
    },
  });
  return stats;
};

// A page's localStorage or sessionStorage, over a Map.
const pageStorage = (rows: Map<string, string>, name = "storage"): Storage =>
  ({
    get length() {
      return rows.size;
    },
    key: (index: number) => [...rows.keys()][index] ?? null,
    getItem: (key: string) => rows.get(key) ?? null,
    setItem: (key: string, value: string) => void rows.set(key, value),
    removeItem: (key: string) => {
      trace?.push(`${name}.removeItem ${key}`);
      rows.delete(key);
    },
    clear: () => {
      trace?.push(`${name}.clear`);
      rows.clear();
    },
  }) as Storage;
let local = new Map<string, string>();
let session = new Map<string, string>();

// One row of each name, as releases before 0.24.0-room.7 wrote it.
const releaseRows = {
  publicKey: "d7".repeat(32),
  secretKey: "9d".repeat(64),
  peerId: "8f14e45f-ceea-467a-9ef5-c3a0e1c2d4b6",
  challengeId: "c9f0f895-fb98-4b91-a6b4-2f4e8e9a7d10",
  challenge: "c4".repeat(32),
  signature: "5e".repeat(64),
};

beforeEach(() => {
  trace = undefined;
  const factory = new IDBFactory();
  const deleteDatabase = factory.deleteDatabase.bind(factory);
  factory.deleteDatabase = (name: string) => {
    trace?.push(`indexedDB.deleteDatabase ${name}`);
    return deleteDatabase(name);
  };
  globals.indexedDB = factory;
  installOpfs(new Map());
  local = new Map();
  session = new Map();
  for (const [name, rows] of [
    ["localStorage", local],
    ["sessionStorage", session],
  ] as const)
    Object.defineProperty(globalThis, name, {
      configurable: true,
      value: pageStorage(rows, name),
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
      expect(await purge()).toBeUndefined();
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
        `${roomHex}-onlyConnectWithKnownPeers`,
        "the-page's-own",
      ])
        local.set(key, "1");
      for (const [key, value] of Object.entries(releaseRows))
        local.set(key, value);
      for (const key of [
        GROUP_HANDOFF_KEY,
        "p2party.groupReload.v3",
        "p2party.roomReload.v1",
        "the-page's-own",
      ])
        session.set(key, "1");

      expect(await purge()).toBeUndefined();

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

  // Each form below is one an earlier release wrote under that name
  // (src/rooms/browserStorage.ts names the releases); every release wrote ""
  // on an identity reset.
  const rsaBase64 =
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "q".repeat(300);
  const written: [string, string, string][] = [
    [
      "publicKey",
      "an RSA key in PEM, 0.2.7",
      `-----BEGIN PUBLIC KEY-----\n${rsaBase64}==\n-----END PUBLIC KEY-----`,
    ],
    ["publicKey", "an Ed25519 key, 0.4.13 to 0.23.0", "d7".repeat(32)],
    ["publicKey", "an ML-DSA-65 identity, 0.18.x", "01" + "a1".repeat(32)],
    ["publicKey", "an SLH-DSA identity, 0.18.x", "02" + "a2".repeat(32)],
    ["publicKey", "an ML-DSA-65 identity, 0.19.0 on", "01" + "b1".repeat(64)],
    ["publicKey", "an SLH-DSA identity, 0.19.0 on", "02" + "b2".repeat(64)],
    [
      "secretKey",
      "an RSA key in PEM, 0.2.7",
      `-----BEGIN PRIVATE KEY-----\n${rsaBase64}\n-----END PRIVATE KEY-----`,
    ],
    ["secretKey", "the Ed25519 key, 0.4.13 to 0.9.2", "9d".repeat(64)],
    ["peerId", "a UUID", "8f14e45f-ceea-467a-9ef5-c3a0e1c2d4b6"],
    ["challengeId", "a UUID", "C9F0F895-FB98-4B91-A6B4-2F4E8E9A7D10"],
    ["challenge", "64 hex", "c4".repeat(32)],
    ["challenge", "64 hex with 0x", "0x" + "c4".repeat(31)],
    ["signature", "an RSA-PSS signature, 0.2.7", "4f".repeat(512)],
    ["signature", "an Ed25519 signature", "5e".repeat(64)],
    ["signature", "an Ed25519 signature with 0x", "0x" + "5E".repeat(63)],
    [
      "signature",
      "an ML-DSA-65 proof, 0.18.0 on",
      "01" + "6d".repeat(1952 + 3309),
    ],
    [
      "signature",
      "an SLH-DSA-SHA2-192s proof, 0.18.0 on",
      "02" + "73".repeat(48 + 16224),
    ],
    ...["publicKey", "secretKey", "peerId", "challengeId", "challenge"].map(
      (key): [string, string, string] => [key, "a reset", ""],
    ),
    ["signature", "a reset", ""],
  ];
  // secretKey held the plaintext account key: whatever may be key material
  // goes, in whichever form.
  const keyMaterial: [string, string][] = [
    ["hex in upper case", "9D".repeat(64)],
    ["hex with 0x", "0x" + "9d".repeat(64)],
    ["hex of another length", "9d".repeat(32)],
    ["base64", "nZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ0="],
    ["base64url", "nZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ0"],
    ["a short token", "hunter2"],
    [
      "a PEM block in lines",
      "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\nAAAA\n-----END EC PRIVATE KEY-----\n",
    ],
    [
      "an encrypted PEM block",
      "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----",
    ],
  ];
  test.each([
    ...written,
    ...keyMaterial.map(([form, value]): [string, string, string] => [
      "secretKey",
      form,
      value,
    ]),
  ])("purge removes %s in a form it may hold ours: %s", (key, _form, value) => {
    const rows = new Map([[key, value]]);
    forgetStoredRows(
      () => pageStorage(rows),
      () => pageStorage(new Map()),
    );
    expect([...rows.keys()]).toEqual([]);
  });

  // The same generic names, holding what no release wrote, and under
  // secretKey nothing that could be a key: the page's own.
  const foreign: [string, string, string][] = [
    ["publicKey", "a PEM header alone", "-----BEGIN PUBLIC KEY-----"],
    [
      "publicKey",
      "a PEM key in lines",
      `-----BEGIN PUBLIC KEY-----\n${"A".repeat(64)}\n${"A".repeat(20)}==\n-----END PUBLIC KEY-----`,
    ],
    ["publicKey", "31 bytes of hex", "d7".repeat(31)],
    ["publicKey", "an unknown suite byte", "03" + "b1".repeat(64)],
    ["publicKey", "a JWK", '{"kty":"OKP","crv":"Ed25519"}'],
    ["secretKey", "a sentence", "the page keeps its own note here"],
    ["secretKey", "a JSON setting", '{"remember":true}'],
    ["peerId", "a name", "alice"],
    ["peerId", "a UUID without dashes", "8f14e45fceea467a9ef5c3a0e1c2d4b6"],
    ["challengeId", "a number", "42"],
    ["challenge", "16 bytes of hex", "c4".repeat(16)],
    ["challenge", "a question", "what is two plus two?"],
    ["signature", "32 bytes of hex", "5e".repeat(32)],
    ["signature", "a short ML-DSA-65 proof", "01" + "6d".repeat(1952)],
    ["signature", "base64", "c2lnbmF0dXJl"],
  ];
  test.each(foreign)("purge keeps a page's own %s: %s", (key, _form, value) => {
    const rows = new Map([[key, value]]);
    forgetStoredRows(
      () => pageStorage(rows),
      () => pageStorage(new Map()),
    );
    expect([...rows.entries()]).toEqual([[key, value]]);
  });

  // What purge() of the main entry did before the packages were split
  // (master 2a2684f), traced by this harness from that tree: the same
  // deletions, in the same order.
  const BEFORE_THE_SPLIT = [
    "worker deleteIdentityEd25519 []",
    "worker deleteIdentityDerivation []",
    'worker deleteDB [{"databases":["p2party-private-group-reload"],"fileDirectories":["p2party-room-files","p2party-reassembled-v26","p2party-reassembled-v25","p2party-reassembled"]}]',
    'opfs root.removeEntry p2party-room-files {"recursive":true}',
    'opfs dir.removeEntry p2party-room-files {"recursive":true}',
    'opfs root.removeEntry p2party-reassembled-v26 {"recursive":true}',
    'opfs root.removeEntry p2party-reassembled-v25 {"recursive":true}',
    'opfs root.removeEntry p2party-reassembled {"recursive":true}',
    "indexedDB.deleteDatabase p2party",
    "indexedDB.deleteDatabase p2party-private-group-reload",
    `localStorage.removeItem ${"ab".repeat(32)}-onlyConnectWithKnownPeers`,
    "localStorage.removeItem p2party.lookup-directory.v1",
    "localStorage.removeItem p2party.introduction-operators.v1",
    "localStorage.removeItem publicKey",
    "localStorage.removeItem secretKey",
    "localStorage.removeItem peerId",
    "localStorage.removeItem challengeId",
    "localStorage.removeItem challenge",
    "localStorage.removeItem signature",
    "sessionStorage.removeItem p2party.groupReload.v4",
    "sessionStorage.removeItem p2party.groupReload.v1",
    "sessionStorage.removeItem p2party.groupReload.v2",
    "sessionStorage.removeItem p2party.groupReload.v3",
    "sessionStorage.removeItem p2party.roomReload.v1",
  ];

  test("purge deletes what the purge before the split deleted, in the same order", async () => {
    installOpfs(new Map([["a-room", Uint8Array.of(1, 2, 3)]]));
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open(ROOM_RELOAD_DATABASE, 1);
      req.onupgradeneeded = () => req.result.createObjectStore("vault");
      req.onsuccess = () => {
        req.result.close();
        resolve();
      };
      req.onerror = () => reject(req.error);
    });
    for (const key of [
      LOOKUP_DIRECTORY_KEY,
      INTRODUCTION_OPERATORS_KEY,
      `${"ab".repeat(32)}-onlyConnectWithKnownPeers`,
      "the-page's-own",
    ])
      local.set(key, "1");
    for (const [key, value] of Object.entries(releaseRows))
      local.set(key, value);
    for (const key of [
      GROUP_HANDOFF_KEY,
      "p2party.groupReload.v3",
      "p2party.roomReload.v1",
      "the-page's-own",
    ])
      session.set(key, "1");
    trace = [];
    await purge();
    expect(trace).toEqual(BEFORE_THE_SPLIT);
  });

  test("purgeStorage deletes nothing unless it is told what to delete", async () => {
    const refused = async (call: () => Promise<void>) => {
      trace = [];
      const error = await call().then(
        () => undefined,
        (thrown: unknown) => thrown,
      );
      expect(error).toBeInstanceOf(TypeError);
      expect(trace).toEqual([]);
    };
    const purgeWith = purgeStorage as (...args: unknown[]) => Promise<void>;
    const targets = { databases: [], fileDirectories: [] };
    await refused(() => purgeWith());
    await refused(() => purgeWith({ databases: [] }, () => {}));
    await refused(() =>
      purgeWith({ databases: [1], fileDirectories: [] }, () => {}),
    );
    await refused(() => purgeWith(targets));
    await refused(() => purgeWith(targets, "forget"));
  });

  test("a received file the browser will not remove rejects with StorageFailedError", async () => {
    installOpfs(new Map([["leftover", Uint8Array.of(1)]]), {
      onRemove: () => {
        throw new DOMException("refused", "NoModificationAllowedError");
      },
    });
    const failure = await purge().then(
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
