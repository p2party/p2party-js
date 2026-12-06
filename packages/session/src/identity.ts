/**
 * @p2party/session/identity: the account identity this browser keeps, its
 * backup and its purge.
 *
 * The encrypted session is `@p2party/session`, rooms are `@p2party/rooms`.
 * This entry holds what lives outside any room: the signing identity in
 * IndexedDB, created from a recovery phrase or restored from one, and the
 * purge that deletes it. It opens no connection.
 */
import { VERSION } from "./version";
import { setWasmSourceUrl } from "@p2party/crypto";
import {
  setAllowedIdentitySigningSuites,
  type IdentitySigningSuite,
} from "./contactIdentity";
import {
  deriveRecoverableSigningIdentity,
  setContactSignatureProvider,
} from "./contactSignature";
import { validateMnemonicWords } from "@p2party/crypto";
import {
  getIdentityDerivation,
  getIdentityEd25519,
  setIdentityDerivation,
  setIdentityEd25519,
} from "./db/api";
import {
  DatabaseUnavailableError,
  DatabaseUpgradeBlockedError,
  DatabaseWorkerError,
  StorageFailedError,
} from "./db/dbErrors";
import type { IdentityDerivation } from "./db/types";
import { CHUNK_LEN } from "@p2party/protocol";
import {
  createRecoverableIdentityWith,
  InvalidRecoveryPhraseError,
  restoreIdentityFromMnemonicWith,
  type CreatedRecoverableIdentity,
  type CreateRecoverableIdentityOptions,
  type IdentityRestoreEffects,
  type RestoredIdentity,
} from "./identityRestore";
import { purgeIdentity, runExclusive } from "./purge";

const toIdentityBuffer = (bytes: Uint8Array): ArrayBuffer => {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
};

/**
 * The real seams behind an identity restore. The ordering contract that uses
 * them lives in `utils/identityRestore`, where it can be asserted without
 * IndexedDB.
 */
const identityRestoreEffects: IdentityRestoreEffects = {
  deriveIdentity: deriveRecoverableSigningIdentity,
  runExclusive,
  writeIdentityEd25519: async ({ publicKey, secretKey }) => {
    // The write boundary copies before it transfers, so this copy of the
    // account secret is ours to wipe rather than something the worker takes.
    const secret = toIdentityBuffer(secretKey);
    try {
      await setIdentityEd25519({ pub: toIdentityBuffer(publicKey), secret });
    } finally {
      if (secret.byteLength > 0) new Uint8Array(secret).fill(0);
    }
  },
  recordDerivation: async () => {
    await setIdentityDerivation("mnemonic");
  },
};

/**
 * Adopt the identity a recovery phrase encodes, in place of the current one.
 *
 * An invalid phrase rejects with `InvalidRecoveryPhraseError` before anything
 * is written, so a typo costs nothing. A phrase that derives a key replaces
 * the stored Ed25519 identity and records that it came from a phrase.
 *
 * @param mnemonic - The recovery phrase, in any transcription
 * @param password - The passphrase the identity was created with, if any
 * @returns The restored suite-qualified signing ID, hex-encoded
 */
const restoreIdentityFromMnemonic = async (
  mnemonic: string,
  password?: string,
  signingSuite?: IdentitySigningSuite,
): Promise<RestoredIdentity> =>
  await restoreIdentityFromMnemonicWith(
    identityRestoreEffects,
    mnemonic,
    password,
    signingSuite,
  );

/**
 * Replace the current identity with a freshly generated, recoverable one and
 * return the phrase that restores it.
 *
 * The phrase is shown once and stored nowhere: it is the only backup, and a
 * caller that drops it before the user has written it down has lost it. A
 * `password` is folded into the derivation and is equally unrecoverable: the
 * phrase alone will not restore the identity without it.
 *
 * @param options - Entropy bits (128 gives 12 words, 256 gives 24) and an
 *   optional passphrase
 * @returns The recovery phrase and the signing identity it now derives
 */
const createRecoverableIdentity = async (
  options?: CreateRecoverableIdentityOptions,
): Promise<CreatedRecoverableIdentity> =>
  await createRecoverableIdentityWith(identityRestoreEffects, options);

/** What the current account key is, and whether a phrase can reproduce it. */
export interface IdentityBackupStatus {
  publicKey: string;
  derivation: IdentityDerivation | null;
}

/**
 * Whether the stored identity can be backed up at all.
 *
 * `derivation` is "mnemonic" only for an identity that was created from a
 * recovery phrase; a "random" one cannot be exported, and the only way to get a
 * recoverable identity is `createRecoverableIdentity`, which replaces it. It is
 * null when no identity is stored, and also when the stored flag no longer
 * describes the stored key: an unreadable provenance hint must never be
 * reported as "this can be backed up".
 *
 * @returns The stored signing identity (empty when there is none) and how it
 *   came into being
 */
const getIdentityBackupStatus = async (): Promise<IdentityBackupStatus> => {
  const stored = await getIdentityEd25519();
  const publicKey = stored ? new Uint8Array(stored.pub).toHex() : "";
  // The read boundary hands back the account secret; nothing here wants it.
  if (stored) new Uint8Array(stored.secret).fill(0);
  return { publicKey, derivation: await getIdentityDerivation() };
};

export const p2party = {
  setWasmSourceUrl,
  setAllowedIdentitySigningSuites,
  setContactSignatureProvider,
  validateMnemonicWords,
  createRecoverableIdentity,
  restoreIdentityFromMnemonic,
  getIdentityBackupStatus,
  purgeIdentity,
  InvalidRecoveryPhraseError,
  StorageFailedError,
  DatabaseUnavailableError,
  DatabaseUpgradeBlockedError,
  DatabaseWorkerError,
  /** Payload bytes in one wire cell. */
  MAX_CHUNK_SIZE: CHUNK_LEN,
  VERSION,
};

export {
  setWasmSourceUrl,
  setAllowedIdentitySigningSuites,
  setContactSignatureProvider,
  validateMnemonicWords,
  createRecoverableIdentity,
  restoreIdentityFromMnemonic,
  getIdentityBackupStatus,
  purgeIdentity,
  InvalidRecoveryPhraseError,
  StorageFailedError,
  DatabaseUnavailableError,
  DatabaseUpgradeBlockedError,
  DatabaseWorkerError,
};

export type { IdentityDerivation };
export type {
  CreatedRecoverableIdentity,
  CreateRecoverableIdentityOptions,
  RestoredIdentity,
};
export type { MnemonicValidation } from "@p2party/crypto";
export type {
  IdentitySigningSuite,
  ContactSignatureProvider,
} from "./contactIdentity";
// One entry of `StorageFailedError.failures`: a file and the browser's error.
export type { FileRemovalFailure } from "./db/dbErrors";
// The kinds of file a room message can carry, for a page that shows them.
export type { MimeType, FileExtension } from "@p2party/protocol";
