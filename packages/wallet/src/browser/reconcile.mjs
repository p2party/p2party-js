/** @import { Hex, Owner, Unit } from "@p2party/ledger-client" */
/** @import { Snapshot } from "../snapshot.mjs" */
/** @import { SpentUnit } from "./public-ledger.mjs" */

/**
 * What became of one receive request. Heights are decimal strings.
 * `verified` says whether the public history was replayed: without it, a
 * request with no unit is "unknown", not "awaiting".
 *
 * @typedef {object} ReceiveStatus
 * @property {string} height The snapshot's height
 * @property {boolean} verified
 * @property {"received" | "spent" | "awaiting" | "unknown"} state
 * @property {Hex} [unitId]
 * @property {Readonly<Unit>} [unit] The unit, when received and verified
 * @property {string} [receivedHeight]
 * @property {string} [spentHeight]
 */

// Match every backed-up request locally. A bare unspent snapshot cannot distinguish a
// previously spent request from one that has never received a unit.
/**
 * The status of each of `accounts`, keyed `"<suite>:<commitment>"`.
 *
 * @param {readonly Owner[]} accounts
 * @param {{ snapshot: Snapshot, created?: Map<Hex, Hex>, spent?: Map<Hex, SpentUnit> }} evidence
 *   - A snapshot, and what a replay of the public history verified
 * @returns {Map<string, Readonly<ReceiveStatus>>}
 */
export function reconcileReceives(accounts, { snapshot, created, spent }) {
  const verified = Boolean(created && spent);
  const height = BigInt(snapshot.height).toString();
  const present = new Map(
    snapshot.units.map((unit) => [unit.commitment, unit]),
  );
  const statuses = new Map();
  for (const account of accounts) {
    const live = present.get(account.commitment),
      gone = spent?.get(account.commitment);
    const status = { height, verified };
    if (live && live.suite === account.suite) {
      status.state = "received";
      status.unitId = live.id;
      if (verified) {
        status.unit = Object.freeze({
          ...live,
          createdHeight: created.get(live.id) ?? "0x0",
          spentHeight: null,
        });
        status.receivedHeight = BigInt(status.unit.createdHeight).toString();
      }
    } else if (gone && gone.suite === account.suite) {
      status.state = "spent";
      status.unitId = gone.id;
      if (gone.createdHeight !== undefined)
        status.receivedHeight = BigInt(gone.createdHeight).toString();
      if (gone.spentHeight !== undefined)
        status.spentHeight = BigInt(gone.spentHeight).toString();
    } else status.state = verified ? "awaiting" : "unknown";
    statuses.set(
      account.suite + ":" + account.commitment,
      Object.freeze(status),
    );
  }
  return statuses;
}
