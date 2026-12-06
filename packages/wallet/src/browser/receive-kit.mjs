import { receiveOwner } from "@p2party/ledger-client";
import {
  BASE64URL,
  CHAIN,
  GENESIS,
  MAX_RECORDS,
  WalletError,
  requireActiveSuite,
  packArchive,
  readSuiteRules,
  unpackArchive,
} from "../format.mjs";
import { generateNativeReceive } from "./keys.mjs";
/** @import { Suite } from "@p2party/ledger-client" */
/** @import { SuiteRules } from "../format.mjs" */
/** @import { OpenedWallet } from "./core.mjs" */

/**
 * A backup with one more receive request, not yet in use: the person saves
 * `archive` as `filename`, and `confirm` opens the wallet from the file
 * they chose and the code they typed, which must be the same. `cancel`, or
 * a confirmed backup, ends it: `archive` is then null.
 *
 * @typedef {object} PendingBackup
 * @property {string | null} archive
 * @property {string} filename
 * @property {() => string} getRecoveryCode A new wallet's code, once;
 *   an existing wallet keeps its own
 * @property {() => void} cancel
 * @property {(fileContents: string, code: string) => Promise<OpenedWallet>} confirm
 */
/**
 * The opened wallet's backup that a new receive request extends.
 *
 * @typedef {object} BackupBase
 * @property {Uint8Array} key
 * @property {string | null} archive
 */

const codeFor = (bytes) => "P2W1-" + bytes.toBase64(BASE64URL);
async function freshRecord(suite, rules) {
  requireActiveSuite(suite, "receive", rules);
  const { der, publicKey } = await generateNativeReceive(suite);
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  try {
    const owner = receiveOwner({ suite, publicKey }, nonce);
    return {
      ...owner,
      key: der.toBase64(BASE64URL),
      nonce: nonce.toBase64(BASE64URL),
    };
  } finally {
    der.fill(0);
    nonce.fill(0);
  }
}

// The caller gets only ciphertext until a reselected file and separately entered code
// reopen all private records. Cancelling/retrying cannot mutate an already open wallet.
// `rules`: the suites the application retired (readSuiteRules of format.mjs).
/**
 * A backup with a new receive request of `suite`: a new wallet's when
 * `base` is null, otherwise the opened wallet's with one more.
 *
 * @param {Suite} suite
 * @param {SuiteRules} rules
 * @param {BackupBase | null} base
 * @param {(archive: string, code: string) => Promise<OpenedWallet>} restore
 *   - Opens the confirmed backup
 * @param {(confirmed: boolean) => void} [onClose] - Called once, when the
 *   pending backup ends
 * @returns {Promise<PendingBackup>}
 */
export async function prepareKit(suite, rules, base, restore, onClose) {
  readSuiteRules(rules);
  const key = base
    ? base.key.slice()
    : crypto.getRandomValues(new Uint8Array(32));
  let live = true,
    confirming = false,
    data,
    archive;
  const cancel = () => {
    if (!live) return;
    live = false;
    key.fill(0);
    archive = null;
    onClose?.(false);
  };
  try {
    if (base) {
      const unpacked = await unpackArchive(base.archive, codeFor(key));
      data = unpacked.data;
      unpacked.key.fill(0);
    } else {
      data = {
        version: 1,
        chainId: CHAIN,
        genesis: GENESIS,
        walletId: crypto.randomUUID(),
        revision: 0,
        receives: [],
      };
    }
    if (data.revision >= MAX_RECORDS)
      throw new WalletError(
        "This wallet already contains 64 receive requests.",
      );
    data.receives.push(await freshRecord(suite, rules));
    data.revision++;
    archive = await packArchive(data, key);
    const { walletId, revision } = data;
    return Object.freeze({
      get archive() {
        return live ? archive : null;
      },
      filename: archiveFilename(walletId, revision),
      getRecoveryCode() {
        if (!live || base)
          throw new WalletError(
            "Use this wallet's separately saved recovery code.",
          );
        return codeFor(key);
      },
      cancel,
      async confirm(fileContents, code) {
        if (!live || confirming)
          throw new WalletError(
            "This pending backup has closed or is being checked.",
          );
        if (typeof fileContents !== "string" || fileContents !== archive)
          throw new WalletError(
            "Choose the exact updated backup you just downloaded.",
          );
        confirming = true;
        try {
          const next = await restore(fileContents, code);
          if (!live) {
            next.lock();
            throw new WalletError("Backup check cancelled.");
          }
          live = false;
          key.fill(0);
          archive = null;
          onClose?.(true);
          return next;
        } finally {
          confirming = false;
        }
      },
    });
  } catch (error) {
    cancel();
    throw error;
  } finally {
    if (data)
      for (const rec of data.receives) {
        rec.nonce = "";
        rec.key = "";
      }
  }
}

/**
 * The file name of a wallet's backup at a revision.
 *
 * @param {string} walletId
 * @param {number} revision
 * @returns {string}
 */
export function archiveFilename(walletId, revision) {
  return "p2party-testnet1-" + walletId + "-r" + revision + ".jwe";
}
