import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { beforeEach, describe, expect, test } from "bun:test";

import { getDB } from "../../../src/session/db/getDB";
import { getWrapKey, wrapSecret } from "../../../src/session/db/ratchetWrap";

beforeEach(() => {
  (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB =
    new IDBFactory();
  lastDispatchedWorkerMessage = undefined;
  lastWorkerTransferredBuffers = [];
});

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n)).buffer;
const eq = (a: ArrayBuffer, b: ArrayBuffer) =>
  Buffer.from(new Uint8Array(a)).equals(Buffer.from(new Uint8Array(b)));

interface WorkerResponse {
  id: number;
  result?: unknown;
  error?: unknown;
}

let nextId = 1;
let lastDispatchedWorkerMessage:
  { id: number; method: string; args: unknown[] } | undefined;
let lastWorkerTransferredBuffers: ArrayBuffer[] = [];

// Dispatches a real message through db.worker.ts's actual `onmessage` handler
// and captures whatever it posts back, matched by id.
async function callWorker(
  method: string,
  args: unknown[],
): Promise<WorkerResponse> {
  await import("../../../src/session/db/db.worker"); // idempotent after the first call
  const id = nextId++;
  let captured: WorkerResponse | undefined;
  (
    globalThis as unknown as {
      postMessage: (
        message: unknown,
        transferOrOptions?: Transferable[] | StructuredSerializeOptions,
      ) => void;
    }
  ).postMessage = (
    message: unknown,
    transferOrOptions?: Transferable[] | StructuredSerializeOptions,
  ) => {
    const transfer = (
      Array.isArray(transferOrOptions)
        ? transferOrOptions
        : (transferOrOptions?.transfer ?? [])
    ).filter((value): value is ArrayBuffer => value instanceof ArrayBuffer);
    lastWorkerTransferredBuffers = transfer;
    captured = structuredClone(message, { transfer }) as WorkerResponse;
  };
  const handler = (
    globalThis as unknown as {
      onmessage: (e: MessageEvent) => Promise<void>;
    }
  ).onmessage;
  // A real Worker receives a structured clone. Preserve that boundary here so
  // worker-side secret wiping cannot mutate the caller's buffers in-process.
  lastDispatchedWorkerMessage = structuredClone({ id, method, args });
  await handler({ data: lastDispatchedWorkerMessage } as MessageEvent);
  if (!captured || captured.id !== id) {
    throw new Error(`worker did not respond to message id ${id}`);
  }
  return captured;
}

async function callWorkersConcurrently(
  calls: Array<{ method: string; args: unknown[] }>,
): Promise<WorkerResponse[]> {
  await import("../../../src/session/db/db.worker");
  const responses = new Map<number, WorkerResponse>();
  const ids = calls.map(() => nextId++);
  (
    globalThis as unknown as {
      postMessage: (
        message: unknown,
        transferOrOptions?: Transferable[] | StructuredSerializeOptions,
      ) => void;
    }
  ).postMessage = (
    message: unknown,
    transferOrOptions?: Transferable[] | StructuredSerializeOptions,
  ) => {
    const transfer = Array.isArray(transferOrOptions)
      ? transferOrOptions
      : (transferOrOptions?.transfer ?? []);
    const response = structuredClone(message, { transfer }) as WorkerResponse;
    responses.set(response.id, response);
  };
  const handler = (
    globalThis as unknown as {
      onmessage: (e: MessageEvent) => Promise<void>;
    }
  ).onmessage;

  await Promise.all(
    calls.map((call, index) =>
      handler({
        data: structuredClone({
          id: ids[index],
          method: call.method,
          args: call.args,
        }),
      } as MessageEvent),
    ),
  );

  return ids.map((id) => {
    const response = responses.get(id);
    if (!response)
      throw new Error(`worker did not respond to message id ${id}`);
    return response;
  });
}

test("the worker holds the identity and nothing of the named rooms", async () => {
  for (const method of [
    "getDBMessageData",
    "storeReceiveChunk",
    "outboxRequest",
    "getPinAttemptState",
    "getIdentityX25519",
  ]) {
    expect((await callWorker(method, [])).error).toBe("Method not found");
  }
});

describe("db.worker identityEd25519 wiring (WebCrypto-wrapped at rest)", () => {
  const revisionMetaId = "identityEd25519Revision";
  const uint64Max = 0xffff_ffff_ffff_ffffn;
  const identityVectors = [
    {
      seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      pub: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    },
    {
      seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      pub: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    },
    {
      seed: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
      pub: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    },
  ] as const;
  let identityVectorIndex = 0;
  beforeEach(() => {
    identityVectorIndex = 0;
  });
  const sampleIdentity = () => {
    const vector =
      identityVectors[identityVectorIndex++ % identityVectors.length];
    const publicBytes = Uint8Array.from(Buffer.from(vector.pub, "hex"));
    const secretBytes = new Uint8Array(64);
    secretBytes.set(Buffer.from(vector.seed, "hex"));
    secretBytes.set(publicBytes, 32);
    return {
      pub: publicBytes.buffer,
      secret: secretBytes.buffer,
    };
  };

  test("round-trips a bigint revision while keeping the raw secret encrypted", async () => {
    const identity = sampleIdentity();
    const set = await callWorker("setIdentityEd25519", [identity]);
    expect(set.error).toBeUndefined();
    expect(set.result).toBe(1n);
    const dispatchedSetIdentity = lastDispatchedWorkerMessage?.args[0] as {
      secret: ArrayBuffer;
    };
    expect(
      [...new Uint8Array(dispatchedSetIdentity.secret)].every(
        (value) => value === 0,
      ),
    ).toBe(true);

    const get = await callWorker("getIdentityEd25519", []);
    expect(get.error).toBeUndefined();
    const restored = get.result as {
      pub: ArrayBuffer;
      secret: ArrayBuffer;
      recordRevision: bigint;
    };
    expect(eq(restored.pub, identity.pub)).toBe(true);
    expect(eq(restored.secret, identity.secret)).toBe(true);
    expect(restored.recordRevision).toBe(1n);
    expect(lastWorkerTransferredBuffers).toHaveLength(1);
    expect(lastWorkerTransferredBuffers[0].byteLength).toBe(0);

    const db = await getDB();
    const raw = (await db.get("meta", "identityEd25519")) as unknown as {
      version: number;
      pub: ArrayBuffer;
      wrappedSecret: ArrayBuffer;
      recordRevision: bigint;
    };
    const revision = (await db.get("meta", revisionMetaId)) as unknown as {
      version: number;
      lastRevision: bigint;
    };
    db.close();
    expect(raw.version).toBe(1);
    expect(raw.recordRevision).toBe(1n);
    expect(revision).toEqual({ version: 1, lastRevision: 1n });
    expect(eq(raw.pub, identity.pub)).toBe(true);
    expect(eq(raw.wrappedSecret, identity.secret)).toBe(false);
    expect(raw.wrappedSecret.byteLength).toBeGreaterThan(
      identity.secret.byteLength,
    );
  });

  test("overwrites monotonically and returns each allocated revision", async () => {
    const first = sampleIdentity();
    const second = sampleIdentity();

    expect((await callWorker("setIdentityEd25519", [first])).result).toBe(1n);
    expect((await callWorker("setIdentityEd25519", [second])).result).toBe(2n);

    const get = await callWorker("getIdentityEd25519", []);
    const restored = get.result as {
      pub: ArrayBuffer;
      secret: ArrayBuffer;
      recordRevision: bigint;
    };
    expect(restored.recordRevision).toBe(2n);
    expect(eq(restored.pub, second.pub)).toBe(true);
    expect(eq(restored.secret, second.secret)).toBe(true);
  });

  test("serializes concurrent sets into unique revisions and a matching final row", async () => {
    const identities = [sampleIdentity(), sampleIdentity(), sampleIdentity()];
    const responses = await callWorkersConcurrently(
      identities.map((identity) => ({
        method: "setIdentityEd25519",
        args: [identity],
      })),
    );
    expect(responses.every((response) => response.error === undefined)).toBe(
      true,
    );

    const allocations = responses.map((response, index) => ({
      revision: response.result as bigint,
      identity: identities[index],
    }));
    expect(
      allocations
        .map(({ revision }) => revision)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    ).toEqual([1n, 2n, 3n]);

    const winner = allocations.find(({ revision }) => revision === 3n);
    expect(winner).toBeDefined();
    const get = await callWorker("getIdentityEd25519", []);
    const restored = get.result as {
      pub: ArrayBuffer;
      secret: ArrayBuffer;
      recordRevision: bigint;
    };
    expect(restored.recordRevision).toBe(3n);
    expect(eq(restored.pub, winner!.identity.pub)).toBe(true);
    expect(eq(restored.secret, winner!.identity.secret)).toBe(true);
  });

  test("delete records a tombstone, repeated delete is idempotent, and recreate cannot ABA", async () => {
    const first = sampleIdentity();
    const second = sampleIdentity();
    expect((await callWorker("setIdentityEd25519", [first])).result).toBe(1n);

    expect(
      (await callWorker("deleteIdentityEd25519", [])).error,
    ).toBeUndefined();
    const dbAfterDelete = await getDB();
    expect(await dbAfterDelete.get("meta", "identityEd25519")).toBeUndefined();
    expect(await dbAfterDelete.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: 2n,
    });
    dbAfterDelete.close();

    expect(
      (await callWorker("deleteIdentityEd25519", [])).error,
    ).toBeUndefined();
    const dbAfterRepeatedDelete = await getDB();
    expect(await dbAfterRepeatedDelete.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: 2n,
    });
    dbAfterRepeatedDelete.close();

    expect((await callWorker("setIdentityEd25519", [second])).result).toBe(3n);
    const restored = (await callWorker("getIdentityEd25519", [])).result as {
      pub: ArrayBuffer;
      recordRevision: bigint;
    };
    expect(restored.recordRevision).toBe(3n);
    expect(eq(restored.pub, second.pub)).toBe(true);
  });

  test("concurrent identity set/delete linearizes revisions", async () => {
    const first = sampleIdentity();
    const replacement = sampleIdentity();
    expect((await callWorker("setIdentityEd25519", [first])).result).toBe(1n);

    const [set, del] = await callWorkersConcurrently([
      { method: "setIdentityEd25519", args: [replacement] },
      { method: "deleteIdentityEd25519", args: [] },
    ]);
    expect(set.error).toBeUndefined();
    expect(del.error).toBeUndefined();
    expect([2n, 3n]).toContain(set.result as bigint);

    const get = await callWorker("getIdentityEd25519", []);
    if (set.result === 2n) {
      // set(2) linearized first, then delete retired it at tombstone 3.
      expect(get.result).toBeUndefined();
    } else {
      // delete retired revision 1 at tombstone 2, then set allocated 3.
      const restored = get.result as {
        pub: ArrayBuffer;
        secret: ArrayBuffer;
        recordRevision: bigint;
      };
      expect(restored.recordRevision).toBe(3n);
      expect(eq(restored.pub, replacement.pub)).toBe(true);
      expect(eq(restored.secret, replacement.secret)).toBe(true);
    }

    const db = await getDB();
    expect(await db.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: 3n,
    });
    db.close();
  });

  test("rejects invalid lengths and mismatched public/secret material without allocating", async () => {
    const invalid = await callWorker("setIdentityEd25519", [
      { pub: rnd(31), secret: rnd(64) },
    ]);
    expect(String(invalid.error)).toContain("invalid key lengths");

    const mismatched = sampleIdentity();
    mismatched.pub = rnd(32);
    const mismatch = await callWorker("setIdentityEd25519", [mismatched]);
    expect(String(mismatch.error)).toContain(
      "public key does not match the secret key",
    );
    const rejectedWorkerSecret = (
      lastDispatchedWorkerMessage?.args[0] as { secret: ArrayBuffer }
    ).secret;
    expect(
      [...new Uint8Array(rejectedWorkerSecret)].every((value) => value === 0),
    ).toBe(true);

    const db = await getDB();
    expect(await db.get("meta", "identityEd25519")).toBeUndefined();
    expect(await db.get("meta", revisionMetaId)).toBeUndefined();
    db.close();
  });

  test("rejects a stored public/secret mismatch without returning custody material", async () => {
    const identity = sampleIdentity();
    await callWorker("setIdentityEd25519", [identity]);
    const db = await getDB();
    const raw = (await db.get("meta", "identityEd25519")) as unknown as {
      version: 1;
      pub: ArrayBuffer;
      wrappedSecret: ArrayBuffer;
      recordRevision: bigint;
    };
    await db.put("meta", { ...raw, pub: rnd(32) }, "identityEd25519");
    db.close();

    const get = await callWorker("getIdentityEd25519", []);
    expect(String(get.error)).toContain(
      "public and secret keys are inconsistent",
    );
    expect(get.result).toBeUndefined();
  });

  test("does not overwrite a malformed stored identity", async () => {
    const identity = sampleIdentity();
    const malformed = {
      version: 1,
      pub: identity.pub,
      wrappedSecret: rnd(91),
      recordRevision: 1n,
    };
    const db = await getDB();
    await db.put("meta", malformed as never, "identityEd25519");
    db.close();

    const get = await callWorker("getIdentityEd25519", []);
    expect(String(get.error)).toContain("wrapped secret is malformed");
    const set = await callWorker("setIdentityEd25519", [sampleIdentity()]);
    expect(String(set.error)).toContain("wrapped secret is malformed");

    const after = await getDB();
    const raw = (await after.get("meta", "identityEd25519")) as unknown as {
      pub: ArrayBuffer;
      wrappedSecret: ArrayBuffer;
      version?: number;
    };
    expect(raw.version).toBe(1);
    expect(eq(raw.pub, malformed.pub)).toBe(true);
    expect(eq(raw.wrappedSecret, malformed.wrappedSecret)).toBe(true);
    expect(await after.get("meta", revisionMetaId)).toBeUndefined();
    after.close();
  });

  test("fails closed on malformed and overflow revision state without partial mutation", async () => {
    const identity = sampleIdentity();
    const malformedDb = await getDB();
    await malformedDb.put(
      "meta",
      { version: 1, lastRevision: "1" } as never,
      revisionMetaId,
    );
    malformedDb.close();

    const malformedSet = await callWorker("setIdentityEd25519", [identity]);
    expect(String(malformedSet.error)).toContain("must be a uint64");
    const afterMalformed = await getDB();
    expect(await afterMalformed.get("meta", "identityEd25519")).toBeUndefined();
    expect(await afterMalformed.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: "1",
    } as never);
    afterMalformed.close();

    (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB =
      new IDBFactory();
    const overflowDb = await getDB();
    await overflowDb.put(
      "meta",
      { version: 1, lastRevision: uint64Max },
      revisionMetaId,
    );
    overflowDb.close();

    const overflowSet = await callWorker("setIdentityEd25519", [identity]);
    expect(String(overflowSet.error)).toContain("revision overflow");
    const afterOverflow = await getDB();
    expect(await afterOverflow.get("meta", "identityEd25519")).toBeUndefined();
    expect(await afterOverflow.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: uint64Max,
    });
    afterOverflow.close();
  });

  test("overflowing delete retains the identity", async () => {
    const identity = sampleIdentity();
    const wrappedSecret = await wrapSecret(await getWrapKey(), identity.secret);
    const db = await getDB();
    const tx = db.transaction("meta", "readwrite");
    await Promise.all([
      tx.store.put(
        {
          version: 1,
          pub: identity.pub,
          wrappedSecret,
          recordRevision: uint64Max,
        },
        "identityEd25519",
      ),
      tx.store.put({ version: 1, lastRevision: uint64Max }, revisionMetaId),
    ]);
    await tx.done;
    db.close();

    const del = await callWorker("deleteIdentityEd25519", []);
    expect(String(del.error)).toContain("revision overflow");

    const after = await getDB();
    expect(await after.get("meta", "identityEd25519")).toBeDefined();
    expect(await after.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: uint64Max,
    });
    after.close();
  });

  test("delete retains the identity tombstone", async () => {
    const identity = sampleIdentity();
    await callWorker("setIdentityEd25519", [identity]);

    const del = await callWorker("deleteIdentityEd25519", []);
    expect(del.error).toBeUndefined();
    expect((await callWorker("getIdentityEd25519", [])).result).toBeUndefined();

    const db = await getDB();
    expect(await db.get("meta", revisionMetaId)).toEqual({
      version: 1,
      lastRevision: 2n,
    });
    db.close();
  });
});

describe("db.worker identityDerivation wiring (non-secret provenance flag)", () => {
  // The flag is bound to the account key it describes, so a rotation must be
  // reproducible here: RFC 8032 vectors give two distinct valid identities.
  const edVectors = [
    {
      seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      pub: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    },
    {
      seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      pub: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    },
  ] as const;

  // setIdentityEd25519 takes ownership of the secret buffer and zeroes it, so
  // every store needs a freshly built identity.
  const edIdentity = (index: number) => {
    const vector = edVectors[index];
    const publicBytes = Uint8Array.from(Buffer.from(vector.pub, "hex"));
    const secretBytes = new Uint8Array(64);
    secretBytes.set(Buffer.from(vector.seed, "hex"));
    secretBytes.set(publicBytes, 32);
    return { pub: publicBytes.buffer, secret: secretBytes.buffer };
  };

  test("getIdentityDerivation is null before anything was ever recorded", async () => {
    const resp = await callWorker("getIdentityDerivation", []);
    expect(resp.error).toBeUndefined();
    expect(resp.result).toBeNull();
  });

  test("set -> get round-trips each derivation and overwrites in place", async () => {
    const setMnemonic = await callWorker("setIdentityDerivation", ["mnemonic"]);
    expect(setMnemonic.error).toBeUndefined();
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "mnemonic",
    );

    const setRandom = await callWorker("setIdentityDerivation", ["random"]);
    expect(setRandom.error).toBeUndefined();
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "random",
    );
  });

  test("deleteIdentityDerivation clears the flag back to null", async () => {
    await callWorker("setIdentityDerivation", ["mnemonic"]);
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "mnemonic",
    );

    const del = await callWorker("deleteIdentityDerivation", []);
    expect(del.error).toBeUndefined();
    const after = await callWorker("getIdentityDerivation", []);
    expect(after.error).toBeUndefined();
    expect(after.result).toBeNull();

    const db = await getDB();
    expect(await db.get("meta", "identityDerivation")).toBeUndefined();
    db.close();
  });

  test("deleting a flag that was never written is not an error", async () => {
    const del = await callWorker("deleteIdentityDerivation", []);
    expect(del.error).toBeUndefined();
    expect((await callWorker("getIdentityDerivation", [])).result).toBeNull();
  });

  test("rejects an unknown derivation and leaves the stored flag untouched", async () => {
    await callWorker("setIdentityDerivation", ["mnemonic"]);

    const bad = await callWorker("setIdentityDerivation", ["imported"]);
    expect(bad.error).toBeDefined();
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "mnemonic",
    );
  });

  test("the stored row is plaintext, non-secret metadata", async () => {
    await callWorker("setIdentityDerivation", ["mnemonic"]);

    const db = await getDB();
    const raw = (await db.get("meta", "identityDerivation")) as unknown as {
      version: number;
      derivation: string;
    };
    db.close();

    expect(raw.version).toBe(1);
    expect(raw.derivation).toBe("mnemonic");
  });

  test("a corrupt row reads back as null instead of claiming recoverability", async () => {
    const db = await getDB();
    await db.put(
      "meta",
      { version: 2, derivation: "mnemonic" } as never,
      "identityDerivation",
    );
    db.close();

    const resp = await callWorker("getIdentityDerivation", []);
    expect(resp.error).toBeUndefined();
    expect(resp.result).toBeNull();
  });

  test("a flag left over from a previous account key reads back as null", async () => {
    await callWorker("setIdentityEd25519", [edIdentity(0)]);
    await callWorker("setIdentityDerivation", ["mnemonic"]);
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "mnemonic",
    );

    // Rotating the account key without touching the flag must not let the old
    // "recoverable" claim describe the new, unrelated identity.
    await callWorker("setIdentityEd25519", [edIdentity(1)]);
    expect((await callWorker("getIdentityDerivation", [])).result).toBeNull();
  });

  test("a flag recorded before any account key still reads back", async () => {
    await callWorker("setIdentityDerivation", ["random"]);
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "random",
    );
  });
});

describe("db.worker reads the identity an older release stored", () => {
  // RFC 8032 test 1: the seed, then the public key, is the secret.
  const pubHex =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
  const seedHex =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  const pub = () => Uint8Array.from(Buffer.from(pubHex, "hex")).buffer;
  const secret = () =>
    Uint8Array.from(Buffer.from(seedHex + pubHex, "hex")).buffer;

  // The database as 0.14.5 to 0.24.0-room.6 leave it (schema 20 to 26): the
  // wrap key and the identity's rows in `meta`, beside the named rooms'
  // stores and rows. `record` is the identity row; the unversioned form is
  // what releases before 0.14.5 wrote.
  const writeOlderDatabase = async (
    version: number,
    record: (wrappedSecret: ArrayBuffer) => Record<string, unknown>,
    rows: Record<string, unknown>,
  ) => {
    const wrapKey = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const wrappedSecret = await wrapSecret(wrapKey, secret());
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open("p2party", version);
      req.onupgradeneeded = () => {
        req.result.createObjectStore("outbox", { keyPath: "transferId" });
        req.result.createObjectStore("messageData", {
          keyPath: ["timestamp", "roomId", "merkleRoot"],
        });
        const meta = req.result.createObjectStore("meta");
        meta.put(wrapKey, "ratchetWrapKey");
        meta.put(record(wrappedSecret), "identityEd25519");
        meta.put({ pub: new ArrayBuffer(32) }, "identityX25519");
        meta.put({ failures: 2 }, "pinAttempts:v3:room");
        for (const [key, value] of Object.entries(rows)) meta.put(value, key);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    db.close();
  };

  test("the versioned record of 0.23.0 and room.6 comes back, with its derivation", async () => {
    await writeOlderDatabase(
      26,
      (wrappedSecret) => ({
        version: 1,
        pub: pub(),
        wrappedSecret,
        recordRevision: 5n,
      }),
      {
        identityEd25519Revision: { version: 1, lastRevision: 5n },
        identityDerivation: {
          version: 1,
          derivation: "mnemonic",
          boundPub: pub(),
        },
      },
    );

    const get = await callWorker("getIdentityEd25519", []);
    expect(get.error).toBeUndefined();
    const restored = get.result as {
      pub: ArrayBuffer;
      secret: ArrayBuffer;
      recordRevision: bigint;
    };
    expect(eq(restored.pub, pub())).toBe(true);
    expect(eq(restored.secret, secret())).toBe(true);
    expect(restored.recordRevision).toBe(5n);
    expect((await callWorker("getIdentityDerivation", [])).result).toBe(
      "mnemonic",
    );

    const db = await getDB();
    expect((await db.getAllKeys("meta")).sort()).toEqual([
      "identityDerivation",
      "identityEd25519",
      "identityEd25519Revision",
      "ratchetWrapKey",
    ]);
    db.close();
  });

  test("the unversioned record of releases before 0.14.5 comes back as revision 1", async () => {
    await writeOlderDatabase(
      20,
      (wrappedSecret) => ({ pub: pub(), wrappedSecret }),
      {},
    );

    const get = await callWorker("getIdentityEd25519", []);
    expect(get.error).toBeUndefined();
    const restored = get.result as {
      pub: ArrayBuffer;
      secret: ArrayBuffer;
      recordRevision: bigint;
    };
    expect(eq(restored.pub, pub())).toBe(true);
    expect(eq(restored.secret, secret())).toBe(true);
    expect(restored.recordRevision).toBe(1n);
    // The next key is revision 2, as it was after the old reader's migration.
    const set = await callWorker("setIdentityEd25519", [
      { pub: pub(), secret: secret() },
    ]);
    expect(set.result).toBe(2n);
  });
});

describe("deleteDB takes its targets from the caller", () => {
  test("it deletes the identity database and the named ones", async () => {
    const other = await new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open("p2party-test-upper-layer", 1);
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    other.onversionchange = () => other.close();
    await getDB();
    const response = await callWorker("deleteDB", [
      { databases: ["p2party-test-upper-layer"], fileDirectories: [] },
    ]);
    expect(response.error).toBeUndefined();
    const left = (await indexedDB.databases()).map(({ name }) => name);
    expect(left).not.toContain("p2party-test-upper-layer");
    expect(left).toHaveLength(0);
  });

  test("it refuses targets that are not lists of names", async () => {
    const response = await callWorker("deleteDB", [
      { databases: "p2party-test-upper-layer", fileDirectories: [] },
    ]);
    expect(response.error).toBeDefined();
  });
});
