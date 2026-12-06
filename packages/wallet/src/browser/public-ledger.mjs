import prefix from "./checkpoint-history.json" with { type: "json" };
import {
  transferIds,
  parseUpgrade,
  checkUpgradeInput,
  testnet1Upgrade,
  hasUpgradeHexLength,
} from "@p2party/ledger-client";
import {
  verifyNativeSignature,
  nativePaymentBody,
} from "@p2party/ledger-client/crypto";
import { joinBytes, sha512 } from "../bytes.mjs";
import { CHAIN, WalletError, exactFields } from "../format.mjs";
import {
  CANONICAL_GENESIS,
  reportedBalance,
  canonicalSnapshot,
} from "../snapshot.mjs";

/** @import { Hex, Suite } from "@p2party/ledger-client" */
/** @import { Snapshot } from "../snapshot.mjs" */

/**
 * A pinned point of the public history: the snapshot at its height and
 * every unit spent before it.
 *
 * @typedef {object} Checkpoint
 * @property {Snapshot} snapshot
 * @property {{ id: Hex, suite: Suite, commitment: Hex }[]} spent
 */
/**
 * A spent unit, with the heights the replay saw it created and spent.
 *
 * @typedef {object} SpentUnit
 * @property {Hex} id
 * @property {Suite} suite
 * @property {Hex} commitment
 * @property {Hex} createdHeight
 * @property {Hex} [spentHeight]
 */
/**
 * What a replay verified: the snapshot at the head, the height each unit
 * was created at (by unit id) and each spent unit (by commitment).
 *
 * @typedef {object} HistoryEvidence
 * @property {Snapshot} snapshot
 * @property {Map<Hex, Hex>} created
 * @property {Map<Hex, SpentUnit>} spent
 */
/**
 * A replay of the public receipts from a checkpoint to a head, page by
 * page. Any receipt that does not verify ends it with a WalletError.
 *
 * @typedef {object} Replay
 * @property {Hex} height The height replayed so far
 * @property {(after: Hex, wires: Hex[], signal?: AbortSignal) => Promise<void>} append
 *   - Replays up to 32 receipts that follow `after`
 * @property {(snapshot: unknown) => HistoryEvidence} finish Checks that
 *   the head's snapshot is what the replay computed
 * @property {() => void} cancel
 */

const UTF8 = new TextEncoder();

const SUITES = new Map([
  [1, { key: 1952, signature: 3309 }],
  [2, { key: 48, signature: 16224 }],
]);
const wireHexLengths = new Set(
  [...SUITES.values()].map((s) => 2 + 2 * (244 + s.key + s.signature)),
);
const LIMIT_BYTES = 8 * 1024 * 1024;
const MAX_MOVES = 256;
const hex = (data) => "0x" + data.toHex();
async function tag(name, ...data) {
  return sha512(
    joinBytes(Uint8Array.of(name.length), UTF8.encode(name), ...data),
  );
}
async function verified(suite, sig, msg, pk, context = new Uint8Array()) {
  if (suite === 1) {
    let key;
    try {
      key = await crypto.subtle.importKey(
        "raw-public",
        pk,
        "ML-DSA-65",
        false,
        ["verify"],
      );
    } catch (error) {
      if (!["NotSupportedError", "TypeError"].includes(error.name)) throw error;
    }
    if (key)
      return crypto.subtle.verify(
        { name: "ML-DSA-65", context },
        key,
        sig,
        msg,
      );
  }
  return verifyNativeSignature(suite, sig, msg, pk, context);
}
function invalid() {
  throw new WalletError(
    "The public receipt history does not verify against the pinned testnet checkpoint.",
  );
}
function checkPointState(checkpoint) {
  const snapshot = checkpoint.snapshot;
  reportedBalance(snapshot, []);
  if (
    !Array.isArray(checkpoint.spent) ||
    BigInt(checkpoint.spent.length) !== BigInt(snapshot.height)
  )
    invalid();
  const unspent = new Map(snapshot.units.map((unit) => [unit.id, unit]));
  const ids = new Set(unspent.keys());
  const commitments = new Set(snapshot.units.map((unit) => unit.commitment));
  for (const entry of checkpoint.spent) {
    if (
      !exactFields(entry, ["id", "suite", "commitment"]) ||
      !SUITES.has(entry.suite) ||
      typeof entry.id !== "string" ||
      entry.id.length !== 130 ||
      !/^0x[0-9a-f]{128}$/.test(entry.id) ||
      typeof entry.commitment !== "string" ||
      entry.commitment.length !== 130 ||
      !/^0x[0-9a-f]{128}$/.test(entry.commitment) ||
      ids.has(entry.id) ||
      commitments.has(entry.commitment)
    )
      invalid();
    ids.add(entry.id);
    commitments.add(entry.commitment);
  }
  const created = new Map(prefix.map((item) => [item.outputId, item.height]));
  const spentAt = new Map(prefix.map((item) => [item.inputId, item.height]));
  const spent = new Map(
    checkpoint.spent.map((item) => [
      item.commitment,
      {
        ...item,
        createdHeight: created.get(item.id) ?? "0x0",
        spentHeight: spentAt.get(item.id),
      },
    ]),
  );
  return { unspent, ids, commitments, created, spent };
}
async function applyWire(state, wire, height, activationHeight) {
  if (height >= activationHeight)
    return applyUpgrade(state, wire, height, activationHeight);
  if (
    typeof wire !== "string" ||
    !wireHexLengths.has(wire.length) ||
    !/^0x[0-9a-f]+$/.test(wire)
  )
    invalid();
  const raw = Uint8Array.fromHex(wire.slice(2));
  const { id: moveId, inputId, outputId } = transferIds(wire, CHAIN);
  const input = state.unspent.get(inputId);
  const suite = SUITES.get(raw[114]);
  if (!input || !suite || input.suite !== raw[114] || !SUITES.has(raw[115]))
    invalid();
  const bodyLength = 244 + suite.key;
  const publicKey = raw.subarray(244, bodyLength);
  const source = hex(
    await tag(
      "unit/owner",
      Uint8Array.of(raw[114]),
      raw.subarray(180, 244),
      await sha512(publicKey),
    ),
  );
  const destination = hex(raw.subarray(116, 180));
  const header = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const weight = header.getBigUint64(98),
    expiry = header.getBigUint64(106);
  if (
    source !== input.commitment ||
    weight !== BigInt(input.weight) ||
    (expiry !== 0n && height > expiry) ||
    state.ids.has(outputId) ||
    state.commitments.has(destination) ||
    !(await verified(
      raw[114],
      raw.subarray(bodyLength),
      await tag("move/body", raw.subarray(0, bodyLength)),
      publicKey,
    ))
  )
    invalid();
  recordPayment(state, input, outputId, destination, raw[115], height);
  return moveId;
}
function recordPayment(state, input, outputId, destination, suite, height) {
  state.spent.set(input.commitment, {
    ...input,
    createdHeight: state.created.get(input.id) ?? "0x0",
    spentHeight: hexHeight(height),
  });
  state.created.set(outputId, "0x" + height.toString(16));
  state.unspent.delete(input.id);
  state.unspent.set(outputId, {
    id: outputId,
    suite,
    commitment: destination,
    weight: input.weight,
  });
  state.ids.add(outputId);
  state.commitments.add(destination);
}
async function applyUpgrade(state, wire, height, activationHeight) {
  if (
    typeof wire !== "string" ||
    !hasUpgradeHexLength(wire.length) ||
    !/^0x[0-9a-f]+$/.test(wire)
  )
    invalid();
  const raw = Uint8Array.fromHex(wire.slice(2)),
    move = parseUpgrade(raw, CHAIN),
    input = state.unspent.get(move.inputId);
  if (
    move.kind === "payment" &&
    nativePaymentBody(raw) !== raw.length - move.signature.length
  )
    invalid();
  if (
    !input ||
    !SUITES.has(move.source.suite) ||
    !SUITES.has(move.destination.suite) ||
    state.ids.has(move.outputId) ||
    state.commitments.has(move.destination.commitment)
  )
    invalid();
  checkUpgradeInput(
    move,
    { ...testnet1Upgrade, activationHeight: hexHeight(activationHeight) },
    {
      ...input,
      spentHeight: null,
      createdHeight: state.created.get(input.id) ?? "0x0",
    },
    height,
  );
  if (
    !(await verified(
      input.suite,
      move.signature,
      move.message,
      move.publicKey,
      move.context,
    ))
  )
    invalid();
  recordPayment(
    state,
    input,
    move.outputId,
    move.destination.commitment,
    move.destination.suite,
    height,
  );
  return move.id;
}

const hexHeight = (h) => "0x" + h.toString(16);
function isHeight(h) {
  return (
    typeof h === "string" &&
    h.length <= 18 &&
    /^0x(?:0|[1-9a-f][0-9a-f]*)$/.test(h) &&
    h === hexHeight(BigInt(h)) &&
    BigInt(h) <= 0x7fff_ffff_ffff_ffffn
  );
}
/**
 * Start a replay of the public history from `checkpoint` to the head at
 * `headHeight`, whose last move is `headMoveId` (null when not checked).
 *
 * @param {Checkpoint} checkpoint
 * @param {Hex} headHeight
 * @param {Hex | null} headMoveId
 * @param {bigint} [activationHeight] - The testnet upgrade's, by default
 * @returns {Replay}
 */
export function createReplay(
  checkpoint,
  headHeight,
  headMoveId,
  activationHeight = BigInt(testnet1Upgrade.activationHeight),
) {
  if (
    !isHeight(headHeight) ||
    BigInt(headHeight) < BigInt(checkpoint.snapshot.height) ||
    (headMoveId !== null &&
      (typeof headMoveId !== "string" ||
        headMoveId.length !== 130 ||
        !/^0x[0-9a-f]{128}$/.test(headMoveId)))
  )
    invalid();
  let state = checkPointState(checkpoint),
    height = BigInt(checkpoint.snapshot.height),
    last = prefix.at(-1).id,
    busy = false;
  const target = BigInt(headHeight);
  return {
    get height() {
      return hexHeight(height);
    },
    async append(after, wires, signal) {
      if (
        !state ||
        busy ||
        after !== hexHeight(height) ||
        !Array.isArray(wires) ||
        !wires.length ||
        wires.length > 32 ||
        height + BigInt(wires.length) > target
      )
        invalid();
      busy = true;
      try {
        let lastYield = performance.now();
        for (const wire of wires) {
          signal?.throwIfAborted();
          last = await applyWire(state, wire, ++height, activationHeight);
          // Keep the signing screen responsive without paying a clamped
          // browser timer for every receipt in a short verification burst.
          if (performance.now() - lastYield >= 8) {
            await new Promise((resolve) => setTimeout(resolve, 0));
            lastYield = performance.now();
          }
        }
        signal?.throwIfAborted();
      } catch (error) {
        state = null;
        if (signal?.aborted || error instanceof WalletError) throw error;
        invalid();
      } finally {
        busy = false;
      }
    },
    finish(snapshot) {
      if (
        !state ||
        busy ||
        height !== target ||
        snapshot?.height !== headHeight ||
        (headMoveId !== null && last !== headMoveId)
      )
        invalid();
      reportedBalance(snapshot, []);
      const verified = {
        ...checkpoint.snapshot,
        height: headHeight,
        units: [...state.unspent.values()],
      };
      if (canonicalSnapshot(verified) !== canonicalSnapshot(snapshot))
        invalid();
      const evidence = {
        snapshot: verified,
        created: state.created,
        spent: state.spent,
      };
      state = null;
      return evidence;
    },
    cancel() {
      state = null;
    },
  };
}
// Retain the old single-response validator for version-one clients and regression vectors.
/**
 * Replay a whole version-one history response, of at most 256 receipts,
 * and return the head's snapshot it verified; a WalletError otherwise.
 *
 * @param {Checkpoint} checkpoint
 * @param {unknown} response
 * @param {AbortSignal} [signal]
 * @param {bigint} [activationHeight]
 * @returns {Promise<Snapshot>}
 */
export async function verifyPublicHistory(
  checkpoint,
  response,
  signal,
  activationHeight,
) {
  try {
    if (
      !exactFields(response, [
        "type",
        "chainId",
        "genesisHash",
        "fromHeight",
        "headHeight",
        "receipts",
        "snapshot",
      ]) ||
      response.type !== "p2party.wallet.snapshot.v1" ||
      response.chainId !== CHAIN ||
      response.genesisHash !== CANONICAL_GENESIS ||
      response.fromHeight !== checkpoint.snapshot.height ||
      !Array.isArray(response.receipts)
    )
      invalid();
    if (response.receipts.length > MAX_MOVES)
      throw new WalletError("This history exceeds the legacy refresh limit.");
    const stream = createReplay(
      checkpoint,
      response.headHeight,
      null,
      activationHeight,
    );
    let size = 0;
    for (let i = 0; i < response.receipts.length; i += 32) {
      const wires = response.receipts.slice(i, i + 32);
      for (const wire of wires) {
        if (typeof wire !== "string") invalid();
        size += wire.length;
        if (size > LIMIT_BYTES)
          throw new WalletError(
            "This history exceeds the legacy refresh limit.",
          );
      }
      await stream.append(stream.height, wires, signal);
    }
    signal?.throwIfAborted();
    return stream.finish(response.snapshot).snapshot;
  } catch (error) {
    if (error instanceof WalletError || signal?.aborted) throw error;
    invalid();
  }
}
