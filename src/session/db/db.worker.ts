import { deleteDB } from "idb";

import { signingSecretBytes } from "../contactIdentity";
import {
  getDB,
  dbName,
  IDENTITY_ED25519_RECORD_VERSION,
  META_KEYS,
} from "./getDB";
import {
  DatabaseUpgradeBlockedError,
  StorageFailedError,
  filesNotRemoved,
  rebuildError,
  serializeError,
  serializeStorageFailure,
} from "./dbErrors";
import type { FileRemovalFailure } from "./dbErrors";
import { getWrapKey, wrapSecret, unwrapSecret } from "./ratchetWrap";

import type {
  PurgeTargets,
  IdentityDerivation,
  IdentityEd25519,
  IdentityEd25519KeyMaterial,
  StoredIdentityDerivation,
  StoredIdentityEd25519,
  StoredIdentityEd25519Revision,
  WorkerMessages,
  WorkerMethodReturnTypes,
} from "./types";

// The account signing identity. Its secret is wrapped by the non-extractable
// AES-GCM key in the `meta` store; the public half remains inspectable. The
// high-water record is kept separately so deleting the identity cannot make a
// later key reuse a revision.
const UINT64_MAX = 0xffff_ffff_ffff_ffffn;
const WRAP_OVERHEAD_BYTES = 12 + 16;

interface StoredIdentityEd25519Bytes {
  pub: ArrayBuffer;
  wrappedSecret: ArrayBuffer;
}

interface ParsedStoredIdentityEd25519 extends StoredIdentityEd25519Bytes {
  recordRevision: bigint;
}

interface IdentityEd25519StorageSnapshot {
  identity: ParsedStoredIdentityEd25519 | undefined;
  revision: StoredIdentityEd25519Revision | undefined;
}

const edIdentityCopyBuffer = (value: ArrayBuffer): ArrayBuffer =>
  value.slice(0);

const edIdentityBuffersEqual = (
  left: ArrayBuffer,
  right: ArrayBuffer,
): boolean => {
  if (left.byteLength !== right.byteLength) return false;
  const a = new Uint8Array(left);
  const b = new Uint8Array(right);
  let difference = 0;
  for (let i = 0; i < a.byteLength; i++) difference |= a[i] ^ b[i];
  return difference === 0;
};

// Defense in depth for direct worker messages and stored rows. Full
// seed-derived consistency is enforced by the main-realm client boundary.
const edIdentityPublicMatchesSecretSuffix = (
  pub: ArrayBuffer,
  secret: ArrayBuffer,
): boolean => {
  if (secret.byteLength !== signingSecretBytes(new Uint8Array(pub)))
    return false;
  if (pub.byteLength !== 32) return true; // PQ seeds have no public suffix. The client verifies their fingerprint.
  const publicBytes = new Uint8Array(pub);
  const secretBytes = new Uint8Array(secret);
  let difference = 0;
  for (let i = 0; i < publicBytes.byteLength; i++) {
    difference |= publicBytes[i] ^ secretBytes[32 + i];
  }
  return difference === 0;
};

const requireExactEdIdentityDataRecord = (
  value: unknown,
  expectedKeys: readonly string[],
  name: string,
): Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`${name} is malformed`);
  const keys = Reflect.ownKeys(value);
  if (
    keys.length !== expectedKeys.length ||
    keys.some((key) => typeof key !== "string" || !expectedKeys.includes(key))
  )
    throw new Error(`${name} is malformed`);
  for (const key of expectedKeys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !("value" in descriptor))
      throw new Error(`${name} is malformed`);
  }
  return value as Record<string, unknown>;
};

const requireEdIdentityU64 = (
  value: unknown,
  name: string,
  allowZero: boolean,
): bigint => {
  if (
    typeof value !== "bigint" ||
    value < 0n ||
    value > UINT64_MAX ||
    (!allowZero && value === 0n)
  )
    throw new Error(`${name} must be a ${allowZero ? "" : "non-zero "}uint64`);
  return value;
};

const requireStoredEdIdentityBytes = (
  record: Record<string, unknown>,
): StoredIdentityEd25519Bytes => {
  const pub = record.pub;
  const wrappedSecret = record.wrappedSecret;
  if (
    !(pub instanceof ArrayBuffer) ||
    signingSecretBytes(new Uint8Array(pub)) === undefined
  )
    throw new Error("Stored Ed25519 public key has an invalid length");
  if (
    !(wrappedSecret instanceof ArrayBuffer) ||
    wrappedSecret.byteLength - WRAP_OVERHEAD_BYTES !==
      signingSecretBytes(new Uint8Array(pub))
  )
    throw new Error("Stored Ed25519 wrapped secret is malformed");
  return { pub, wrappedSecret };
};

const parseStoredIdentityEd25519 = (
  value: unknown,
): ParsedStoredIdentityEd25519 | undefined => {
  if (value === undefined) return undefined;
  const record = requireExactEdIdentityDataRecord(
    value,
    ["version", "pub", "wrappedSecret", "recordRevision"],
    "Stored Ed25519 identity",
  );
  if (record.version !== IDENTITY_ED25519_RECORD_VERSION)
    throw new Error("Stored Ed25519 identity version is unsupported");
  return {
    ...requireStoredEdIdentityBytes(record),
    recordRevision: requireEdIdentityU64(
      record.recordRevision,
      "Stored Ed25519 identity revision",
      false,
    ),
  };
};

const parseIdentityEd25519Revision = (
  value: unknown,
): StoredIdentityEd25519Revision | undefined => {
  if (value === undefined) return undefined;
  const record = requireExactEdIdentityDataRecord(
    value,
    ["version", "lastRevision"],
    "Ed25519 identity revision record",
  );
  if (record.version !== IDENTITY_ED25519_RECORD_VERSION)
    throw new Error("Ed25519 identity revision version is unsupported");
  return {
    version: IDENTITY_ED25519_RECORD_VERSION,
    lastRevision: requireEdIdentityU64(
      record.lastRevision,
      "Ed25519 identity high-water revision",
      true,
    ),
  };
};

const assertEdIdentityRevisionConsistency = (
  identity: ParsedStoredIdentityEd25519 | undefined,
  revision: StoredIdentityEd25519Revision | undefined,
): void => {
  if (
    identity !== undefined &&
    (revision === undefined ||
      identity.recordRevision !== revision.lastRevision)
  )
    throw new Error("Stored Ed25519 identity revision state is inconsistent");
};

const incrementEdIdentityRevision = (revision: bigint): bigint => {
  if (revision >= UINT64_MAX)
    throw new Error("Ed25519 identity revision overflow");
  return revision + 1n;
};

type RepoDatabase = Awaited<ReturnType<typeof getDB>>;

const readIdentityEd25519StorageSnapshot = async (
  db: RepoDatabase,
): Promise<IdentityEd25519StorageSnapshot> => {
  const tx = db.transaction("meta", "readonly");
  const store = tx.objectStore("meta");
  const [identityValue, revisionValue] = await Promise.all([
    store.get(META_KEYS.identity),
    store.get(META_KEYS.identityRevision),
  ]);
  await tx.done;
  const identity = parseStoredIdentityEd25519(identityValue);
  const revision = parseIdentityEd25519Revision(revisionValue);
  assertEdIdentityRevisionConsistency(identity, revision);
  return { identity, revision };
};

async function fnGetIdentityEd25519(): Promise<IdentityEd25519 | undefined> {
  const db = await getDB();
  try {
    const { identity } = await readIdentityEd25519StorageSnapshot(db);
    if (!identity) return undefined;
    const secret = await unwrapSecret(
      await getWrapKey(),
      identity.wrappedSecret,
    );
    if (!edIdentityPublicMatchesSecretSuffix(identity.pub, secret)) {
      new Uint8Array(secret).fill(0);
      throw new Error("Stored Ed25519 public and secret keys are inconsistent");
    }
    return {
      pub: edIdentityCopyBuffer(identity.pub),
      secret,
      recordRevision: identity.recordRevision,
    };
  } finally {
    db.close();
  }
}

async function fnSetIdentityEd25519(
  identity: IdentityEd25519KeyMaterial,
): Promise<bigint> {
  const ownedMessageSecret =
    typeof identity === "object" &&
    identity !== null &&
    identity.secret instanceof ArrayBuffer
      ? new Uint8Array(identity.secret)
      : undefined;
  try {
    if (
      !(identity.pub instanceof ArrayBuffer) ||
      !(identity.secret instanceof ArrayBuffer) ||
      identity.secret.byteLength !==
        signingSecretBytes(new Uint8Array(identity.pub))
    )
      throw new Error("Ed25519 identity has invalid key lengths");
    if (!edIdentityPublicMatchesSecretSuffix(identity.pub, identity.secret))
      throw new Error("Ed25519 public key does not match the secret key");

    const pub = edIdentityCopyBuffer(identity.pub);
    const secret = edIdentityCopyBuffer(identity.secret);
    let wrappedSecret: ArrayBuffer;
    try {
      const key = await getWrapKey();
      wrappedSecret = await wrapSecret(key, secret);
    } finally {
      new Uint8Array(secret).fill(0);
    }

    const db = await getDB();
    try {
      const tx = db.transaction("meta", "readwrite");
      const store = tx.objectStore("meta");
      const [identityValue, revisionValue] = await Promise.all([
        store.get(META_KEYS.identity),
        store.get(META_KEYS.identityRevision),
      ]);
      const currentIdentity = parseStoredIdentityEd25519(identityValue);
      const currentRevision = parseIdentityEd25519Revision(revisionValue);
      assertEdIdentityRevisionConsistency(currentIdentity, currentRevision);
      const recordRevision = incrementEdIdentityRevision(
        currentRevision?.lastRevision ?? 0n,
      );
      const stored: StoredIdentityEd25519 = {
        version: IDENTITY_ED25519_RECORD_VERSION,
        pub,
        wrappedSecret,
        recordRevision,
      };
      const revision: StoredIdentityEd25519Revision = {
        version: IDENTITY_ED25519_RECORD_VERSION,
        lastRevision: recordRevision,
      };
      await Promise.all([
        store.put(stored, META_KEYS.identity),
        store.put(revision, META_KEYS.identityRevision),
      ]);
      await tx.done;
      return recordRevision;
    } finally {
      db.close();
    }
  } finally {
    ownedMessageSecret?.fill(0);
  }
}

async function fnDeleteIdentityEd25519(): Promise<void> {
  const db = await getDB();
  try {
    const tx = db.transaction("meta", "readwrite");
    const meta = tx.objectStore("meta");
    const [identityValue, revisionValue] = await Promise.all([
      meta.get(META_KEYS.identity),
      meta.get(META_KEYS.identityRevision),
    ]);
    const identity = parseStoredIdentityEd25519(identityValue);
    const revision = parseIdentityEd25519Revision(revisionValue);
    assertEdIdentityRevisionConsistency(identity, revision);
    if (identity !== undefined) {
      const retiredRevision = incrementEdIdentityRevision(
        revision?.lastRevision ?? 0n,
      );
      await meta.put(
        {
          version: IDENTITY_ED25519_RECORD_VERSION,
          lastRevision: retiredRevision,
        } satisfies StoredIdentityEd25519Revision,
        META_KEYS.identityRevision,
      );
      await meta.delete(META_KEYS.identity);
    }
    await tx.done;
  } finally {
    db.close();
  }
}

// Whether the account identity was derived from a recovery phrase. Non-secret
// and never a key, but durable: after a reload the app can only tell the user
// "you can back this identity up" if it remembers how the key was created.
// It lives in the `meta` store beside the identity.
const IDENTITY_DERIVATION_RECORD_VERSION = 1;

const isIdentityDerivation = (value: unknown): value is IdentityDerivation =>
  value === "random" || value === "mnemonic";

/**
 * A malformed or future-versioned row is reported as unknown rather than
 * thrown: the only fail-safe reading of an unreadable provenance hint is "we
 * cannot promise this identity is recoverable", and a throw here would fail
 * a read over a value no protocol step depends on.
 */
const parseStoredIdentityDerivation = (
  value: unknown,
): StoredIdentityDerivation | undefined => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  const record = value as Record<string, unknown>;
  if (record.version !== IDENTITY_DERIVATION_RECORD_VERSION) return undefined;
  if (!isIdentityDerivation(record.derivation)) return undefined;
  const boundPub = record.boundPub;
  if (boundPub !== null && !(boundPub instanceof ArrayBuffer)) return undefined;
  if (
    boundPub instanceof ArrayBuffer &&
    signingSecretBytes(new Uint8Array(boundPub)) === undefined
  )
    return undefined;
  return {
    version: IDENTITY_DERIVATION_RECORD_VERSION,
    derivation: record.derivation,
    boundPub,
  };
};

const storedIdentityEd25519Pub = (value: unknown): ArrayBuffer | undefined => {
  try {
    return parseStoredIdentityEd25519(value)?.pub;
  } catch {
    // An unreadable identity row is the Ed25519 path's problem to report; here
    // it only means the flag has nothing it can still be bound to.
    return undefined;
  }
};

async function fnGetIdentityDerivation(): Promise<IdentityDerivation | null> {
  const db = await getDB();
  let derivationValue: unknown;
  let identityValue: unknown;
  try {
    const tx = db.transaction("meta", "readonly");
    const store = tx.objectStore("meta");
    [derivationValue, identityValue] = await Promise.all([
      store.get(META_KEYS.derivation),
      store.get(META_KEYS.identity),
    ]);
    await tx.done;
  } finally {
    db.close();
  }

  const stored = parseStoredIdentityDerivation(derivationValue);
  if (stored === undefined) return null;
  if (stored.boundPub === null) return stored.derivation;

  // The claim was recorded against a specific account key. If that key is gone
  // or was replaced, the claim no longer describes the identity in use.
  const currentPub = storedIdentityEd25519Pub(identityValue);
  if (currentPub === undefined) return null;
  return edIdentityBuffersEqual(stored.boundPub, currentPub)
    ? stored.derivation
    : null;
}

async function fnSetIdentityDerivation(
  derivation: IdentityDerivation,
): Promise<void> {
  if (!isIdentityDerivation(derivation))
    throw new Error("Identity derivation value is unsupported");
  const db = await getDB();
  try {
    const tx = db.transaction("meta", "readwrite");
    const store = tx.objectStore("meta");
    // Bind in the same transaction that writes the flag, so a concurrent
    // identity rotation cannot be recorded as the key this claim describes.
    const boundPub = storedIdentityEd25519Pub(
      await store.get(META_KEYS.identity),
    );
    await store.put(
      {
        version: IDENTITY_DERIVATION_RECORD_VERSION,
        derivation,
        boundPub:
          boundPub === undefined ? null : edIdentityCopyBuffer(boundPub),
      } satisfies StoredIdentityDerivation,
      META_KEYS.derivation,
    );
    await tx.done;
  } finally {
    db.close();
  }
}

async function fnDeleteIdentityDerivation(): Promise<void> {
  const db = await getDB();
  try {
    await db.delete("meta", META_KEYS.derivation);
  } finally {
    db.close();
  }
}

const opfsStorage = ():
  { getDirectory?: () => Promise<FileSystemDirectoryHandle> } | undefined =>
  (
    globalThis as unknown as {
      navigator?: {
        storage?: { getDirectory?: () => Promise<FileSystemDirectoryHandle> };
      };
    }
  ).navigator?.storage;

const isNotFound = (error: unknown): boolean =>
  (error as { name?: string } | null)?.name === "NotFoundError";

// What was thrown, as an Error that keeps its name and message.
const thrownError = (error: unknown): Error =>
  error instanceof Error ? error : rebuildError(serializeError(error));

// The names of the directory's entries. Chromium 159 was measured to list a
// file that is held open (docs/e2e/opfs-remove/).
async function listStoredFiles(
  dir: FileSystemDirectoryHandle,
): Promise<string[]> {
  const listed: string[] = [];
  const entries = (
    dir as unknown as { keys: () => AsyncIterable<string> }
  ).keys();
  for await (const name of entries) listed.push(name);
  return listed;
}

// Remove the whole directory (a separate storage system that deleteDatabase
// cannot touch). Chromium 159 was measured to refuse that, and to remove
// nothing, while a handle on any file inside is open
// (docs/e2e/opfs-remove/); then every entry that can be removed (a file, or
// a room's directory of files) is removed one by one, and the ones that
// cannot are returned.
async function removeAllStoredFiles(
  directoryName: string,
): Promise<FileRemovalFailure[]> {
  const storage = opfsStorage();
  if (!storage || typeof storage.getDirectory !== "function") return [];
  const root = await storage.getDirectory();
  const removeDirectory = async (): Promise<boolean> => {
    try {
      await root.removeEntry(directoryName, { recursive: true });
    } catch (error) {
      // Not there is fine: nothing was left.
      if (!isNotFound(error)) return false;
    }
    return true;
  };
  if (await removeDirectory()) return [];
  let dir: FileSystemDirectoryHandle;
  try {
    dir = await root.getDirectoryHandle(directoryName);
  } catch (error) {
    if (isNotFound(error)) return [];
    throw error;
  }
  const failures: FileRemovalFailure[] = [];
  for (const name of await listStoredFiles(dir))
    try {
      await dir.removeEntry(name, { recursive: true });
    } catch (error) {
      if (!isNotFound(error))
        failures.push({
          path: `${directoryName}/${name}`,
          error: thrownError(error),
        });
    }
  // With every entry gone only the empty directory is left; removing it is
  // tidying, and a refusal of that leaves no file behind.
  if (failures.length === 0) await removeDirectory();
  return failures;
}

const names = (value: unknown): readonly string[] => {
  if (!Array.isArray(value) || !value.every((v) => typeof v === "string"))
    throw new TypeError("p2party: purge targets must be lists of names");
  return value as readonly string[];
};

// A full wipe. It does everything it can, and then reports each received file
// it could not remove: a purge never reports done while plaintext it tried to
// remove is still on disk. Every database is deleted either way. A room's
// reload database closes itself when asked to (GroupReload).
async function fnDeleteDB(targets: PurgeTargets): Promise<void> {
  const databases = names(targets?.databases);
  const fileDirectories = names(targets?.fileDirectories);
  let leftBehind: FileRemovalFailure[] = [];
  try {
    for (const directory of fileDirectories)
      leftBehind.push(...(await removeAllStoredFiles(directory)));
  } catch (error) {
    // The directory could not be reached at all: no file can be named.
    leftBehind = [{ path: "", error: thrownError(error) }];
  }

  for (const name of [dbName, ...databases])
    await deleteDB(name, {
      blocked() {
        console.error(`p2party: deleting the ${name} database is blocked`);
      },
    });
  if (leftBehind.length > 0)
    throw filesNotRemoved(leftBehind, "p2party: the purge could not remove");
}

onmessage = async (e: MessageEvent) => {
  const message = e.data as WorkerMessages;
  const { id, method } = message;
  try {
    let result: WorkerMethodReturnTypes[typeof method];
    switch (method) {
      case "getIdentityEd25519":
        result = await fnGetIdentityEd25519();
        break;
      case "setIdentityEd25519":
        result = await fnSetIdentityEd25519(...message.args);
        break;
      case "deleteIdentityEd25519":
        await fnDeleteIdentityEd25519();
        result = undefined;
        break;
      case "getIdentityDerivation":
        result = await fnGetIdentityDerivation();
        break;
      case "setIdentityDerivation":
        await fnSetIdentityDerivation(...message.args);
        result = undefined;
        break;
      case "deleteIdentityDerivation":
        await fnDeleteIdentityDerivation();
        result = undefined;
        break;
      case "deleteDB":
        await fnDeleteDB(...message.args);
        result = undefined;
        break;
      default:
        postMessage({ id, error: "Method not found" });
        return;
    }

    if (method === "getIdentityEd25519" && result !== undefined) {
      // The secret moves out of this worker rather than being copied.
      const { secret } = result as IdentityEd25519;
      try {
        (
          globalThis as unknown as {
            postMessage(value: unknown, transfer: Transferable[]): void;
          }
        ).postMessage({ id, result }, [secret]);
      } catch (error) {
        if (secret.byteLength) new Uint8Array(secret).fill(0);
        throw error;
      }
    } else {
      postMessage({ id, result });
    }
  } catch (error: unknown) {
    postMessage({
      id,
      error: String(error),
      ...(error instanceof DatabaseUpgradeBlockedError
        ? { errorCode: error.code }
        : {}),
      // The browser's own failure for each file crosses as data, since an
      // error's cause and fields do not survive String().
      ...(error instanceof StorageFailedError
        ? {
            errorCode: error.code,
            errorDetail: serializeStorageFailure(error),
          }
        : {}),
    });
  }
};
