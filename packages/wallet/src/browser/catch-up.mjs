import { CHAIN, WalletError, exactFields } from "../format.mjs";
import { CANONICAL_GENESIS } from "../snapshot.mjs";
import { createReplay } from "./public-ledger.mjs";
/** @import { Hex } from "@p2party/ledger-client" */
/** @import { Checkpoint, HistoryEvidence } from "./public-ledger.mjs" */

/**
 * A catch-up with a validator: `accept` takes each message it sends and
 * returns the acknowledgement to send back, or, after the last page, the
 * evidence it verified. Any message out of turn cancels it with a
 * WalletError.
 *
 * @typedef {object} CatchUpSession
 * @property {() => void} cancel
 * @property {(message: unknown, signal?: AbortSignal) => Promise<{ ack: { type: string, nonce: string, height: Hex } } | { evidence: HistoryEvidence }>} accept
 */

const kind = "p2party.wallet.catchup.";
const isNonce = (value) =>
  typeof value === "string" &&
  value.length === 64 &&
  /^[0-9a-f]{64}$/.test(value);
/**
 * A catch-up from `checkpoint` to the validator's head.
 *
 * @param {Checkpoint} checkpoint
 * @param {bigint} [activationHeight]
 * @returns {CatchUpSession}
 */
export function catchUpSession(checkpoint, activationHeight) {
  let nonce,
    stream,
    busy = false,
    closed = false;
  function cancel() {
    closed = true;
    stream?.cancel();
  }
  const error = () =>
    new WalletError(
      "The complete validator history was not verified. Your last observation is preserved.",
    );
  return {
    cancel,
    async accept(message, signal) {
      if (closed || busy || !isNonce(message?.nonce)) {
        cancel();
        throw error();
      }
      busy = true;
      try {
        signal?.throwIfAborted();
        if (!stream && message.type === kind + "start.v1") {
          if (
            !exactFields(message, [
              "type",
              "nonce",
              "chainId",
              "genesisHash",
              "fromHeight",
              "headHeight",
              "headMoveId",
            ]) ||
            message.chainId !== CHAIN ||
            message.genesisHash !== CANONICAL_GENESIS ||
            message.fromHeight !== checkpoint.snapshot.height ||
            typeof message.headMoveId !== "string"
          )
            throw error();
          nonce = message.nonce;
          stream = createReplay(
            checkpoint,
            message.headHeight,
            message.headMoveId,
            activationHeight,
          );
        } else {
          if (!stream || message.nonce !== nonce) throw error();
          if (
            message.type === kind + "page.v1" &&
            exactFields(message, ["type", "nonce", "afterHeight", "receipts"])
          ) {
            await stream.append(message.afterHeight, message.receipts, signal);
          } else if (
            message.type === kind + "done.v1" &&
            exactFields(message, ["type", "nonce", "snapshot"])
          ) {
            const evidence = stream.finish(message.snapshot);
            closed = true;
            return { evidence };
          } else throw error();
        }
        signal?.throwIfAborted();
        if (closed) throw error();
        return { ack: { type: kind + "ack.v1", nonce, height: stream.height } };
      } catch (e) {
        cancel();
        if (signal?.aborted || e instanceof WalletError) throw e;
        throw error();
      } finally {
        busy = false;
      }
    },
  };
}
