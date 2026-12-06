/** Ed25519 account key material accepted by the worker write boundary. */
export interface IdentityEd25519KeyMaterial {
  pub: ArrayBuffer;
  secret: ArrayBuffer;
}

/** Signing identity returned by the worker read boundary. */
export interface IdentityEd25519 extends IdentityEd25519KeyMaterial {
  /** Persistent, non-reused uint64 revision allocated by IndexedDB. */
  recordRevision: bigint;
}

/** At-rest signing identity record (meta key "identityEd25519"). */
export interface StoredIdentityEd25519 {
  version: 1;
  pub: ArrayBuffer;
  wrappedSecret: ArrayBuffer;
  recordRevision: bigint;
}

/** Persistent Ed25519 revision high-water/tombstone record in the meta store. */
export interface StoredIdentityEd25519Revision {
  version: 1;
  lastRevision: bigint;
}

/**
 * How the current account signing identity came into being. "mnemonic" means it
 * was derived from a recovery phrase and can therefore be reproduced from one;
 * "random" means it was generated from a random seed and is unrecoverable.
 * Non-secret: it says nothing about the phrase or the key, only about whether a
 * backup is possible at all.
 */
export type IdentityDerivation = "random" | "mnemonic";

/** At-rest derivation record (meta key "identityDerivation"). */
export interface StoredIdentityDerivation {
  version: 1;
  derivation: IdentityDerivation;
  /**
   * The canonical signing identity this claim describes, when one was stored at the
   * time it was recorded. A flag whose binding no longer matches the stored
   * account key is reported as unknown rather than carried over: claiming
   * recoverability for a key that was never derived from a phrase would hand
   * the user a backup that restores someone else's identity.
   */
  boundPub: ArrayBuffer | null;
}

// Each method and its arguments
export type WorkerMessages =
  | { id: number; method: "getIdentityEd25519"; args: [] }
  | {
      id: number;
      method: "setIdentityEd25519";
      args: [identity: IdentityEd25519KeyMaterial];
    }
  | { id: number; method: "deleteIdentityEd25519"; args: [] }
  | { id: number; method: "getIdentityDerivation"; args: [] }
  | {
      id: number;
      method: "setIdentityDerivation";
      args: [derivation: IdentityDerivation];
    }
  | { id: number; method: "deleteIdentityDerivation"; args: [] }
  | { id: number; method: "deleteDB"; args: [targets: PurgeTargets] };

/**
 * What a full purge deletes besides the identity database: the IndexedDB
 * databases and the origin-private directories of the layers above, which
 * the caller names. The worker deletes the directories first.
 */
export interface PurgeTargets {
  readonly databases: readonly string[];
  readonly fileDirectories: readonly string[];
}

export interface WorkerMethodReturnTypes {
  getIdentityEd25519: IdentityEd25519 | undefined;
  setIdentityEd25519: bigint;
  deleteIdentityEd25519: undefined;
  getIdentityDerivation: IdentityDerivation | null;
  setIdentityDerivation: undefined;
  deleteIdentityDerivation: undefined;
  deleteDB: undefined;
}
