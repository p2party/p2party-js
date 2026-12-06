import { encodeQR } from "qr";
import {
  CHAIN,
  GENESIS,
  WalletError,
  checkSuite,
  exactFields,
} from "../format.mjs";
/** @import { Hex, Owner, Unit } from "@p2party/ledger-client" */
/** @import { PaymentProposal } from "../format.mjs" */

/**
 * A payment request, as {@link parsePaymentRequest} reads it: one unit to
 * `recipient`.
 *
 * @typedef {object} PaymentRequest
 * @property {"p2party.payment-request"} type
 * @property {1 | 2} version
 * @property {Hex} chainId
 * @property {string} genesis
 * @property {"0x1"} weight
 * @property {Owner} recipient
 */
/**
 * A transfer that pays a request, for `reviewTransfer` and `signPayment` of
 * an opened wallet.
 *
 * @typedef {PaymentProposal & { version?: 2 }} TransferRequest
 */

const wrongRequest = () =>
  new WalletError(
    "Choose a public one-unit payment request for the P2Party testnet.",
  );
function publicOwner(value) {
  if (
    !exactFields(value, ["suite", "commitment"]) ||
    typeof value.commitment !== "string" ||
    value.commitment.length !== 130 ||
    !/^0x[0-9a-f]{128}$/.test(value.commitment)
  )
    throw wrongRequest();
  checkSuite(value.suite);
  return { suite: value.suite, commitment: value.commitment };
}
/**
 * The text of a payment request to `owner`, in the request's version.
 *
 * @param {Owner} owner
 * @param {1 | 2} [version]
 * @returns {string}
 */
export function serializePaymentRequest(owner, version = 1) {
  if (version !== 1 && version !== 2) throw wrongRequest();
  return JSON.stringify({
    type: "p2party.payment-request",
    version,
    chainId: CHAIN,
    genesis: GENESIS,
    weight: "0x1",
    recipient: publicOwner(owner),
  });
}
/**
 * Read a payment request's text; a WalletError for anything but one valid
 * request of the testnet.
 *
 * @param {unknown} text
 * @returns {PaymentRequest}
 */
export function parsePaymentRequest(text) {
  try {
    if (typeof text !== "string" || text.length > 2048) throw wrongRequest();
    const data = JSON.parse(text);
    // The public schema uses eight different property names. Refuse duplicate destinations.
    const names = [...text.matchAll(/("(?:[^"\\]|\\.)*")\s*:/g)].map((match) =>
      JSON.parse(match[1]),
    );
    if (names.length !== 8 || new Set(names).size !== 8) throw wrongRequest();
    if (
      !exactFields(data, [
        "type",
        "version",
        "chainId",
        "genesis",
        "weight",
        "recipient",
      ]) ||
      data.type !== "p2party.payment-request" ||
      (data.version !== 1 && data.version !== 2) ||
      data.chainId !== CHAIN ||
      data.genesis !== GENESIS ||
      data.weight !== "0x1"
    )
      throw wrongRequest();
    const recipient = publicOwner(data.recipient);
    return {
      type: data.type,
      version: data.version,
      chainId: CHAIN,
      genesis: GENESIS,
      weight: "0x1",
      recipient,
    };
  } catch {
    throw wrongRequest();
  }
}
/**
 * The transfer of `input`, one unspent unit, that pays the request in
 * `requestText`, expiring after `expiryHeight`.
 *
 * @param {Unit} input
 * @param {string} requestText
 * @param {Hex} expiryHeight
 * @returns {TransferRequest & { version: 2 }}
 */
export function composeTransfer(input, requestText, expiryHeight) {
  const { recipient, weight } = parsePaymentRequest(requestText);
  if (!input || input.weight !== weight)
    throw new WalletError(
      "Choose one unspent testnet unit for this payment request.",
    );
  return {
    version: 2,
    chainId: CHAIN,
    genesis: GENESIS,
    input,
    recipient,
    expiryHeight,
  };
}

/**
 * A payment request drawn as a QR code, as a `data:` URL of an image.
 *
 * @param {string} text
 * @returns {string}
 */
export function requestQrDataUrl(text) {
  const request = parsePaymentRequest(text);
  const canonical = serializePaymentRequest(request.recipient, request.version);
  return encodeQR(canonical, "data-url", {
    ecc: "medium",
    border: 4,
    scale: 4,
  });
}
