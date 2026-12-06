import { CompactEncrypt, compactDecrypt } from "jose";
import {
  readHandle,
  signatureSuites,
  testnet1Upgrade,
} from "@p2party/ledger-client";
/** @import { Hex, Owner, Suite, Unit } from "@p2party/ledger-client" */

/**
 * The suites an application has retired for new uses: lists of suite ids.
 *
 * @typedef {object} SuiteRules
 * @property {number[]} retiredReceives Suites no new receive request uses
 * @property {number[]} retiredSignatures Suites that sign nothing new
 */
/**
 * One receive request of a backup: its key and nonce in base64url, its
 * suite and the commitment they make.
 *
 * @typedef {object} WalletRecord
 * @property {string} key The signing key, PKCS#8 DER in base64url
 * @property {string} nonce The 32-byte receive nonce, in base64url
 * @property {Suite} suite
 * @property {Hex} commitment
 */
/**
 * What a backup holds, once opened.
 *
 * @typedef {object} WalletData
 * @property {1} version
 * @property {Hex} chainId
 * @property {string} genesis
 * @property {string} walletId A version-4 UUID
 * @property {number} revision How many receive requests it holds
 * @property {WalletRecord[]} receives
 */
/**
 * A transfer to review: one unspent unit of this wallet, its recipient and
 * the height after which the transfer expires.
 *
 * @typedef {object} PaymentProposal
 * @property {Hex} chainId
 * @property {string} genesis
 * @property {Unit} input
 * @property {Owner} recipient
 * @property {Hex} expiryHeight
 */
/**
 * A transfer as the wallet reviewed it, for a person to read before it is
 * signed: heights and weights are decimal strings.
 *
 * @typedef {object} ReviewedPayment
 * @property {Hex} chainId
 * @property {string} genesis
 * @property {Hex} inputId
 * @property {Hex} source The commitment that spends
 * @property {Suite} sourceSuite
 * @property {string} weight
 * @property {Owner} recipient
 * @property {Hex} readHandle The recipient's read handle
 * @property {string} expiry
 */

/** The testnet's chain id. */
export const CHAIN = testnet1Upgrade.chainId;
// V1 wallet archives seal the original file fingerprint in their authenticated format.
export const GENESIS =
  "0x38d42d50a5a6d5ceb43fd6f63235e542716b1df5ccff59161c5fd7810aed17c6";
export const PROOF_CHAIN =
  "0x672e21c7b187a36b7f61f219ceb1d3c34fbf3eb5d39ec9723a7ed168fd0fc7a1";
/** The longest backup the wallet opens, in characters. */
export const MAX_ARCHIVE = 2 * 1024 * 1024;
/** The protected header of every backup. */
export const HEADER = { alg: "dir", enc: "A256GCM", typ: "p2party-wallet+jwe" };
/** Byte fields: base64url without padding (RFC 4648 section 5), as the
 * platform writes them. */
export const BASE64URL = { alphabet: "base64url", omitPadding: true };
const PROTECTED = new TextEncoder()
  .encode(JSON.stringify(HEADER))
  .toBase64(BASE64URL);
// These are the two spending-key implementations the testnet wallet can restore.
/** The suites a wallet restores, by id, with their algorithms. */
export const ALGORITHMS = new Map(
  signatureSuites
    .filter(({ id }) => id === 1 || id === 2)
    .map(({ id, algorithm }) => [id, algorithm]),
);
/**
 * A suite's name for a person, such as "ML-DSA-65".
 *
 * @param {number} id
 * @returns {string}
 */
export const suiteName = (id) =>
  ALGORITHMS.get(id)
    ?.toUpperCase()
    .replace(/(\d)S$/, "$1s") ?? "Unknown suite";
// Only a user-requested, network-wide lookup can narrow new operations. It
// contains no wallet data and never changes historical key/backup decoding.
let lastObservedPolicy;
/**
 * Take the suite policy a validator returned, if it is valid and no older
 * or wider than the one taken before; a WalletError otherwise. Receive
 * requests and signatures then use only the suites it allows.
 *
 * @param {unknown} result - The validator's `{ chainId, genesisHash,
 *   forHeight, receiveSuites, spendSuites }`
 * @returns {void}
 */
export function observeSuitePolicy(result) {
  const canonicalHeight = (h) =>
    typeof h === "string" && /^0x[1-9a-f][0-9a-f]{0,15}$/.test(h);
  const suiteSet = (ids) =>
    Array.isArray(ids) &&
    ids.length <= signatureSuites.length &&
    ids.every((id) => signatureSuites.some((suite) => suite.id === id)) &&
    new Set(ids).size === ids.length;
  requireWallet(
    result?.chainId === CHAIN &&
      result.genesisHash === testnet1Upgrade.genesisHash &&
      canonicalHeight(result.forHeight) &&
      suiteSet(result.receiveSuites) &&
      suiteSet(result.spendSuites),
    "The validator returned an invalid policy.",
  );
  if (
    lastObservedPolicy &&
    (BigInt(result.forHeight) < BigInt(lastObservedPolicy.forHeight) ||
      !result.receiveSuites.every((id) =>
        lastObservedPolicy.receiveSuites.includes(id),
      ) ||
      !result.spendSuites.every((id) =>
        lastObservedPolicy.spendSuites.includes(id),
      ))
  )
    throw new WalletError(
      "The validator returned an older or conflicting suite policy.",
    );
  lastObservedPolicy = {
    forHeight: result.forHeight,
    receiveSuites: [...result.receiveSuites],
    spendSuites: [...result.spendSuites],
  };
}
function validatorAllows(id, purpose) {
  return (
    !lastObservedPolicy ||
    (purpose === "receive"
      ? lastObservedPolicy.receiveSuites
      : lastObservedPolicy.spendSuites
    ).includes(id)
  );
}
/**
 * The suites an application has retired for new uses, as it passes them:
 * `{ retiredReceives, retiredSignatures }`, each a list of suite ids (the
 * `wallet` part of p2party.com's crypto-policy.json). Anything else is a
 * WalletError: a wallet never guesses which suites are retired.
 *
 * @param {unknown} rules
 * @returns {SuiteRules}
 */
export function readSuiteRules(rules) {
  const ids = (value) =>
    Array.isArray(value) && value.every((id) => Number.isSafeInteger(id));
  requireWallet(
    exactFields(rules, ["retiredReceives", "retiredSignatures"]) &&
      ids(rules.retiredReceives) &&
      ids(rules.retiredSignatures),
    "The wallet needs the retired suites: { retiredReceives, retiredSignatures }.",
  );
  return rules;
}
/**
 * A WalletError unless `id` may be used for `purpose` under `rules` and the
 * last policy a validator returned.
 *
 * @param {number} id
 * @param {"receive" | "sign"} purpose
 * @param {SuiteRules} rules
 * @returns {void}
 */
export function requireActiveSuite(id, purpose, rules) {
  readSuiteRules(rules);
  checkSuite(id);
  if (purpose !== "receive" && purpose !== "sign")
    throw new WalletError("Unknown key use.");
  const retired =
    purpose === "receive" ? rules.retiredReceives : rules.retiredSignatures;
  requireWallet(
    !retired.includes(id) && validatorAllows(id, purpose),
    purpose === "receive"
      ? "This suite is retired for new receive requests. Choose another signing suite."
      : "This suite is retired for new signatures.",
  );
}
/**
 * The suites a new receive request may use.
 *
 * @param {SuiteRules} rules
 * @returns {Suite[]}
 */
export function receivingSuites(rules) {
  const { retiredReceives } = readSuiteRules(rules);
  return [...ALGORITHMS.keys()].filter(
    (id) => !retiredReceives.includes(id) && validatorAllows(id, "receive"),
  );
}
/** The most receive requests a backup holds. */
export const MAX_RECORDS = 64;
const utf8 = new TextDecoder("utf-8", { fatal: true });
/** A failure the wallet words for a person: its message can be shown. */
export class WalletError extends Error {}
/**
 * A WalletError with `message` unless `ok`.
 *
 * @param {unknown} ok
 * @param {string} message
 * @returns {asserts ok}
 */
export function requireWallet(ok, message) {
  if (!ok) throw new WalletError(message);
}
/**
 * Whether `value` is a plain object with exactly the own properties `names`.
 *
 * @param {unknown} value
 * @param {readonly string[]} names
 * @returns {value is Record<string, unknown>}
 */
export function exactFields(value, names) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === names.length &&
    names.every((name) => Object.hasOwn(value, name))
  );
}
/**
 * A WalletError unless `suite` is one a wallet restores.
 *
 * @param {unknown} suite
 * @returns {asserts suite is Suite}
 */
export function checkSuite(suite) {
  requireWallet(
    ALGORITHMS.has(suite),
    "Select a supported testnet signing suite.",
  );
}
/**
 * The bytes of a canonical base64url field of `min` to `max` bytes; an Error
 * otherwise.
 *
 * @param {unknown} value
 * @param {number} min
 * @param {number} max
 * @returns {Uint8Array}
 */
export function bytes(value, min, max) {
  if (
    typeof value !== "string" ||
    value.length > Math.ceil((max * 4) / 3) ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  )
    throw new Error("Invalid encoding");
  let out;
  try {
    out = Uint8Array.fromBase64(value, { alphabet: "base64url" });
  } catch {
    throw new Error("Invalid encoding");
  }
  if (out.length < min || out.length > max || out.toBase64(BASE64URL) !== value)
    throw new Error("Invalid encoding");
  return out;
}
// Both native and browser writers use the same authenticated envelope and fresh JOSE IV.
/**
 * Seal a backup under its 32-byte key: a JSON Web Encryption, compact.
 *
 * @param {WalletData} data
 * @param {Uint8Array} key
 * @returns {Promise<string>}
 */
export async function packArchive(data, key) {
  const plain = new TextEncoder().encode(JSON.stringify(data));
  try {
    return await new CompactEncrypt(plain)
      .setProtectedHeader(HEADER)
      .encrypt(key);
  } finally {
    plain.fill(0);
  }
}
/**
 * Open a backup with its recovery code (`P2W1-…`); a WalletError for any
 * backup or code that does not open, whatever the reason. The caller wipes
 * the key it returns.
 *
 * @param {unknown} archive
 * @param {unknown} code
 * @returns {Promise<{ key: Uint8Array, data: WalletData }>}
 */
export async function unpackArchive(archive, code) {
  let key, plaintext;
  try {
    if (
      typeof archive !== "string" ||
      archive.length > MAX_ARCHIVE ||
      !archive.startsWith(PROTECTED + "..")
    )
      throw new Error();
    const fields = archive.split(".");
    if (
      fields.length !== 5 ||
      fields[2].length !== 16 ||
      fields[4].length !== 22 ||
      /[^A-Za-z0-9_-]/.test(fields.slice(2).join(""))
    )
      throw new Error();
    // Reject non-canonical encodings, including modified unused tag bits.
    bytes(fields[4], 16, 16);
    const ciphertext = bytes(fields[3], 1, MAX_ARCHIVE);
    ciphertext.fill(0);
    if (typeof code !== "string" || !/^P2W1-[A-Za-z0-9_-]{43}$/.test(code))
      throw new Error();
    key = bytes(code.slice(5), 32, 32);
    ({ plaintext } = await compactDecrypt(archive, key, {
      keyManagementAlgorithms: ["dir"],
      contentEncryptionAlgorithms: ["A256GCM"],
    }));
    const data = JSON.parse(utf8.decode(plaintext));
    if (
      !exactFields(data, [
        "version",
        "chainId",
        "genesis",
        "walletId",
        "revision",
        "receives",
      ]) ||
      data.version !== 1 ||
      data.chainId !== CHAIN ||
      data.genesis !== GENESIS ||
      typeof data.walletId !== "string" ||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
        data.walletId,
      ) ||
      !Array.isArray(data.receives) ||
      data.receives.length < 1 ||
      data.receives.length > MAX_RECORDS ||
      data.revision !== data.receives.length
    )
      throw new Error();

    if (
      data.receives.some(
        (v) =>
          !exactFields(v, ["key", "nonce", "suite", "commitment"]) ||
          !ALGORITHMS.has(v.suite),
      ) ||
      new Set(data.receives.map((v) => v.commitment)).size !==
        data.receives.length
    )
      throw new Error();
    return { key, data };
  } catch {
    key?.fill(0);
    throw new WalletError(
      "Could not open this testnet backup. Check the file and its recovery code.",
    );
  } finally {
    plaintext?.fill(0);
  }
}
/**
 * Check a transfer that one of `accounts` makes, and return it as a person
 * reads it; a WalletError for anything else.
 *
 * @param {unknown} request - A {@link PaymentProposal}
 * @param {readonly Owner[]} accounts - The owners this wallet holds
 * @returns {ReviewedPayment}
 */
export function reviewPayment(request, accounts) {
  requireWallet(
    exactFields(request, [
      "chainId",
      "genesis",
      "input",
      "recipient",
      "expiryHeight",
    ]) &&
      request.chainId === CHAIN &&
      request.genesis === GENESIS,
    "Choose a transfer request for the testnet.",
  );
  const { input, recipient, expiryHeight } = request;
  const isId = (value) =>
    typeof value === "string" &&
    value.length === 130 &&
    /^0x[0-9a-f]{128}$/.test(value);
  const isQuantity = (value) =>
    typeof value === "string" &&
    value.length <= 18 &&
    /^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/.test(value) &&
    "0x" + BigInt(value).toString(16) === value;
  requireWallet(
    exactFields(input, [
      "id",
      "suite",
      "commitment",
      "weight",
      "createdHeight",
      "spentHeight",
    ]) &&
      isId(input.id) &&
      isId(input.commitment) &&
      isQuantity(input.weight) &&
      isQuantity(input.createdHeight) &&
      input.spentHeight === null,
    "Provide the complete unspent unit from demos_getUnit.",
  );
  const weight = BigInt(input.weight);
  requireWallet(
    weight > 0n && (weight & (weight - 1n)) === 0n,
    "The input must be a whole native unit of valid weight.",
  );
  requireWallet(
    accounts.some(
      (owner) =>
        owner.commitment === input.commitment && owner.suite === input.suite,
    ),
    "This backup cannot spend the selected input.",
  );
  requireWallet(
    exactFields(recipient, ["suite", "commitment"]) &&
      isId(recipient.commitment) &&
      recipient.commitment !== input.commitment,
    "Provide a fresh full recipient commitment and suite.",
  );
  checkSuite(recipient.suite);
  requireWallet(
    isQuantity(expiryHeight) &&
      BigInt(expiryHeight) > BigInt(input.createdHeight),
    "Choose a finite expiry after the input creation height.",
  );
  return {
    chainId: CHAIN,
    genesis: GENESIS,
    inputId: input.id,
    source: input.commitment,
    sourceSuite: input.suite,
    weight: weight.toString(),
    recipient: { ...recipient },
    readHandle: readHandle(recipient),
    expiry: BigInt(expiryHeight).toString(),
  };
}
