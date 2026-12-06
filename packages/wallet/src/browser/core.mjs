import {
  receiveOwner,
  readHandle,
  signTransfer,
  transferIds,
  receiveOwnerV2,
  signOwnershipClaim,
  signPaymentV2,
  ledgerTransferIds,
  testnet1Upgrade,
} from "@p2party/ledger-client";
import {
  bytes,
  CHAIN,
  PROOF_CHAIN,
  unpackArchive,
  reviewPayment,
  readSuiteRules,
  requireActiveSuite,
  WalletError,
} from "../format.mjs";
import { reportedBalance, snapshotFingerprint } from "../snapshot.mjs";
import { prepareKit } from "./receive-kit.mjs";
import { serializePaymentRequest } from "./receive.mjs";
import { importSigner } from "./keys.mjs";
/** @import { Hex, Owner, Suite, Unit } from "@p2party/ledger-client" */
/** @import { ReviewedPayment, SuiteRules } from "../format.mjs" */
/** @import { PendingBackup } from "./receive-kit.mjs" */
/** @import { TransferRequest } from "./receive.mjs" */

/**
 * One receive request of an opened wallet, with its read handle.
 *
 * @typedef {Owner & { readHandle: Hex }} ReceiveAccount
 */
/**
 * A signed transfer, ready to send: its wire bytes and the ids they give.
 * A version-1 transfer also names the receive request that spends.
 *
 * @typedef {object} SignedTransfer
 * @property {Hex} chainId
 * @property {Hex} moveId
 * @property {Hex} inputId
 * @property {Hex} outputId
 * @property {Hex} wire
 * @property {Owner} recipient
 * @property {Suite} [suite]
 * @property {Hex} [commitment]
 * @property {Hex} [readHandle]
 */
/**
 * A wallet opened from its backup, in this tab's memory only. `lock` wipes
 * its keys; after it, every method that needs a key fails.
 *
 * @typedef {object} OpenedWallet
 * @property {readonly ReceiveAccount[]} accounts
 * @property {readonly Owner[]} owners Each request's owner and its
 *   upgraded owner
 * @property {(commitment: Hex) => Owner} upgradedOwner
 * @property {number} revision
 * @property {string} walletId
 * @property {(request: TransferRequest) => ReviewedPayment} reviewTransfer
 * @property {(suite: Suite) => Promise<PendingBackup>} prepareReceive
 * @property {(commitment: Hex, version?: 1 | 2) => string} paymentRequest
 * @property {(snapshot: unknown) => Promise<{ amount: string, height: string, fingerprint: string }>} balance
 * @property {(commitment: Hex) => Promise<SignedTransfer>} prove Proves
 *   that the wallet holds a request's key, on a chain of its own
 * @property {(request: TransferRequest, headHeight?: Hex | bigint) => Promise<SignedTransfer>} signPayment
 * @property {(input: Unit, height: bigint) => Promise<SignedTransfer>} claimUnit
 * @property {() => void} lock
 */

function release(records) {
  for (const { signer, nonce } of records.values()) {
    signer.lock();
    nonce.fill(0);
  }
  records.clear();
}

// Kept in one tab's JS memory only. Loading a replacement fails atomically at the caller.
// `rules`: the suites the application retired (readSuiteRules of format.mjs).
/**
 * Open a wallet from its backup and recovery code, checking every key
 * against the request it makes; a WalletError otherwise.
 *
 * @param {string} archive
 * @param {string} code
 * @param {SuiteRules} rules
 * @param {(opened: number, total: number) => void} [progress]
 * @returns {Promise<OpenedWallet>}
 */
export async function restoreWallet(archive, code, rules, progress) {
  readSuiteRules(rules);
  const { key, data } = await unpackArchive(archive, code);
  const records = new Map();
  try {
    for (const item of data.receives) {
      await new Promise((resolve) => setTimeout(resolve, 0));
      const der = bytes(item.key, 32, 12 * 1024);
      let nonce, signer;
      try {
        nonce = bytes(item.nonce, 32, 32);
        signer = importSigner(der, item.suite);
        const owner = receiveOwner(signer, nonce);
        if (owner.commitment !== item.commitment) throw new Error();
        records.set(owner.commitment, {
          signer,
          nonce,
          upgraded: Object.freeze(receiveOwnerV2(CHAIN, signer, nonce)),
          descriptor: Object.freeze({
            ...owner,
            readHandle: readHandle(owner),
          }),
        });
      } catch (error) {
        nonce?.fill(0);
        signer?.lock();
        throw error;
      } finally {
        der.fill(0);
        item.key = "";
        item.nonce = "";
      }
      progress?.(records.size, data.revision);
    }
  } catch {
    key.fill(0);
    release(records);
    throw new WalletError(
      "Could not verify the keys and receive requests in this backup.",
    );
  }
  return openedWallet(
    records,
    data.walletId,
    data.revision,
    { key, archive },
    rules,
  );
}

const reopen = (rules) => (archive, code) =>
  restoreWallet(archive, code, rules);

/**
 * A new wallet's first backup, with one receive request of `suite`.
 *
 * @param {Suite} suite
 * @param {SuiteRules} rules
 * @returns {Promise<PendingBackup>}
 */
export function prepareNewWallet(suite, rules) {
  return prepareKit(suite, rules, null, reopen(rules));
}

function openedWallet(records, walletId, revision, base, rules) {
  let pending = null,
    preparing = false;
  function lock() {
    const stage = pending;
    pending = null;
    stage?.cancel();
    base.key.fill(0);
    base.archive = null;
    release(records);
  }
  async function prepareReceive(suite) {
    if (!records.size)
      throw new WalletError("Open the wallet to create a receive request.");
    if (pending || preparing)
      throw new WalletError("Finish or cancel the current backup first.");
    preparing = true;
    try {
      const stage = await prepareKit(
        suite,
        rules,
        base,
        reopen(rules),
        (confirmed) => {
          pending = null;
          if (confirmed) lock();
        },
      );
      if (!records.size) {
        stage.cancel();
        throw new WalletError("The wallet was closed.");
      }
      pending = stage;
      return stage;
    } finally {
      preparing = false;
    }
  }
  const accounts = Object.freeze(
    [...records.values()].map(({ descriptor }) => descriptor),
  );
  const allOwners = Object.freeze(
    [...records.values()].flatMap((r) => [r.descriptor, r.upgraded]),
  );
  function entry(commitment) {
    const value =
      records.get(commitment) ??
      [...records.values()].find((r) => r.upgraded.commitment === commitment);
    if (!value)
      throw new WalletError(
        "Open the wallet and choose one of its receive requests.",
      );
    return value;
  }
  async function signed(chainId, input, recipient, expiryHeight) {
    const { signer, nonce, descriptor } = entry(input.commitment);
    const wire = await signTransfer(
      { chainId, input, recipient, expiryHeight },
      signer,
      nonce,
    );
    const { id: moveId, inputId, outputId } = transferIds(wire, chainId);
    return {
      ...descriptor,
      wire,
      moveId,
      inputId,
      outputId,
      chainId,
      recipient,
    };
  }
  function reviewTransfer(request) {
    if (records.size === 0)
      throw new WalletError("Open your wallet to review a transfer.");
    if (
      request.version !== 2 &&
      BigInt(request.input.createdHeight) >=
        BigInt(testnet1Upgrade.activationHeight) &&
      entry(request.input.commitment).upgraded.commitment ===
        request.input.commitment
    )
      throw new WalletError(
        "Use a version 2 receive request from the recipient.",
      );
    const { version, ...proposal } = request;
    if (version !== undefined && version !== 2)
      throw new WalletError("Unknown payment format.");
    const review = reviewPayment(proposal, allOwners);
    requireActiveSuite(review.sourceSuite, "sign", rules);
    requireActiveSuite(review.recipient.suite, "receive", rules);
    return review;
  }
  return Object.freeze({
    accounts,
    owners: allOwners,
    upgradedOwner(commitment) {
      return entry(commitment).upgraded;
    },
    revision,
    walletId,
    reviewTransfer,
    prepareReceive,
    paymentRequest(commitment, version = 1) {
      requireActiveSuite(entry(commitment).descriptor.suite, "receive", rules);
      if (version === 2)
        return serializePaymentRequest(entry(commitment).upgraded, 2);
      const { suite } = entry(commitment).descriptor;
      return serializePaymentRequest({ suite, commitment });
    },
    async balance(snapshot) {
      if (records.size === 0)
        throw new WalletError("Open your wallet to check its balance.");
      const report = reportedBalance(snapshot, allOwners);
      return { ...report, fingerprint: await snapshotFingerprint(snapshot) };
    },
    async prove(commitment) {
      const {
        signer,
        descriptor: { suite },
      } = entry(commitment);
      const recipient = receiveOwner(
        signer,
        crypto.getRandomValues(new Uint8Array(32)),
      );
      const id = "0x" + crypto.getRandomValues(new Uint8Array(64)).toHex();
      return signed(
        PROOF_CHAIN,
        {
          id,
          suite,
          commitment,
          weight: "0x1",
          createdHeight: "0x0",
          spentHeight: null,
        },
        recipient,
        1n,
      );
    },
    async signPayment(request, headHeight) {
      reviewTransfer(request);
      if (request.version === 2) {
        const { signer, nonce } = entry(request.input.commitment);
        const created = BigInt(request.input.createdHeight),
          expiry = BigInt(request.expiryHeight);
        const activation = BigInt(testnet1Upgrade.directSpendHeight);
        const first = created + 1n > activation ? created + 1n : activation;
        const next =
          headHeight === undefined
            ? expiry > first + 86400n
              ? expiry - 86400n
              : first
            : BigInt(headHeight) + 1n;
        const wire = await signPaymentV2(
          testnet1Upgrade,
          request.input,
          request.recipient,
          next,
          expiry,
          signer,
          nonce,
        );
        const {
          id: moveId,
          inputId,
          outputId,
        } = ledgerTransferIds(wire, CHAIN);
        return {
          chainId: CHAIN,
          moveId,
          inputId,
          outputId,
          wire,
          recipient: request.recipient,
        };
      }
      return signed(
        CHAIN,
        request.input,
        request.recipient,
        BigInt(request.expiryHeight),
      );
    },
    async claimUnit(input, height) {
      const { signer, nonce, upgraded } = entry(input.commitment);
      requireActiveSuite(input.suite, "sign", rules);
      requireActiveSuite(upgraded.suite, "receive", rules);
      const wire = await signOwnershipClaim(
        testnet1Upgrade,
        input,
        height,
        signer,
        nonce,
      );
      const { id: moveId, inputId, outputId } = ledgerTransferIds(wire, CHAIN);
      return {
        chainId: CHAIN,
        moveId,
        inputId,
        outputId,
        wire,
        recipient: upgraded,
      };
    },
    lock,
  });
}
