import {
  createMessageChunkSealer,
  type TransferCellBindings,
  type TransferChunkSealer,
} from "./messageChunkCrypto";
import { isRatchetGateOpen, type RatchetGateLease } from "./ratchetGate";
import { throwIfTransferAborted, waitWithTransferAbort } from "./transferAbort";
import type { IRTCPeerConnection } from "../api/webrtc/interfaces";
import type { LibCrypto } from "../cryptography/libcrypto";
import type { PqMessageKeyContext } from "../cryptography/pqMessageKey";
import type { RatchetHeader } from "../cryptography/ratchet";

interface Step {
  messageKey: Uint8Array;
  header: RatchetHeader;
  pqContext: PqMessageKeyContext | null;
}
export type DurableRatchetStep = (
  epc: IRTCPeerConnection,
  room: string,
  module: LibCrypto,
  beforeCommit?: undefined,
  signal?: AbortSignal,
  /** The staged message's Merkle root; a named prekey is bound to it. */
  merkleRoot?: Uint8Array,
) => Promise<Step>;
interface Transfer {
  transferId: string;
  merkleRootHex: string;
  cellBindings: TransferCellBindings;
  expiresAt?: number;
}
interface Entry {
  room: string;
  peer: string;
  transfer: string;
  root: string;
  epc: IRTCPeerConnection;
  lease: RatchetGateLease;
  prekeys: IRTCPeerConnection["namedPrekeys"];
  stop: () => void;
  expires: ReturnType<typeof setTimeout>;
  ready: Promise<Step>;
  step?: Step;
  sealer?: TransferChunkSealer;
  ended?: "confirmed" | "cancelled";
}

// The durable outbox contains at most 32 messages and 64 recipients each.
// Only this browser's live authenticated sessions own these key handles.
const entries = new Map<string, Entry>();
const borrowed = new WeakMap<Uint8Array, Entry>();
const key = (room: string, peer: string, transfer: string) =>
  JSON.stringify([room, peer, transfer]);

/** Only a durable terminal receipt for this exact recipient can produce this result. */
export class OutboundReceiptConfirmed extends Error {
  constructor() {
    super("Recipient already confirmed the pending message");
  }
}

function ensureLive(entry: Entry) {
  if (entry.ended === "confirmed") throw new OutboundReceiptConfirmed();
  if (
    entry.ended ||
    entry.lease.retired?.aborted ||
    entry.epc.roomId !== entry.room ||
    entry.epc.withPeerPublicKey !== entry.peer ||
    entry.epc.namedPrekeys !== entry.prekeys ||
    entry.lease !== entry.epc.ratchetGateLease ||
    !isRatchetGateOpen(entry.room, entry.epc.withPeerId, entry.lease)
  )
    throw Error("Outbound session has been retired");
}

function discard(entry: Entry, reason: "confirmed" | "cancelled") {
  if (entry.ended) return;
  entry.ended = reason;
  const k = key(entry.room, entry.peer, entry.transfer);
  if (entries.get(k) === entry) entries.delete(k);
  entry.lease.retired?.removeEventListener("abort", entry.stop);
  clearTimeout(entry.expires);
  entry.step?.messageKey.fill(0);
  entry.step?.pqContext?.rootKey.fill(0);
  if (reason === "cancelled") entry.step?.pqContext?.abandon?.();
  entry.step = undefined;
  entry.sealer?.wipe();
}

export function forgetOutboundSessionKeys(
  room?: string,
  transfer?: string,
  peer?: string,
  confirmed = false,
) {
  for (const entry of entries.values()) {
    if (
      (room === undefined || entry.room === room) &&
      (!transfer || entry.transfer === transfer) &&
      (!peer || entry.peer === peer)
    )
      discard(entry, confirmed ? "confirmed" : "cancelled");
  }
}

export function outboxRatchetStep(
  message: Transfer,
  advance: DurableRatchetStep,
): DurableRatchetStep {
  if (message.expiresAt === undefined) return advance;
  const expiresAt = message.expiresAt;
  return async (epc, room, module, unused, signal, merkleRoot) => {
    throwIfTransferAborted(signal);
    const lease = epc.ratchetGateLease,
      peer = epc.withPeerPublicKey;
    if (
      epc.roomId !== room ||
      !lease ||
      lease.retired?.aborted ||
      !isRatchetGateOpen(room, epc.withPeerId, lease) ||
      expiresAt <= Date.now()
    )
      throw Error("No live authenticated session for the pending message");
    const k = key(room, peer, message.transferId);
    let entry = entries.get(k);
    if (
      entry &&
      (entry.lease !== lease ||
        entry.epc !== epc ||
        entry.prekeys !== epc.namedPrekeys)
    ) {
      discard(entry, "cancelled");
      entry = undefined;
    }
    if (!entry) {
      // The assignment and map insertion precede the first asynchronous
      // reservation, so two claims of this logical send share one prekey.
      const retired = () => discard(owner, "cancelled");
      const owner: Entry = {
        room,
        peer,
        transfer: message.transferId,
        root: message.merkleRootHex,
        epc,
        lease,
        prekeys: epc.namedPrekeys,
        stop: retired,
        expires: setTimeout(retired, expiresAt - Date.now()),
        ready: Promise.resolve()
          .then(async () => {
            ensureLive(owner);
            const step = await advance(
              epc,
              room,
              module,
              unused,
              signal,
              merkleRoot,
            );
            try {
              ensureLive(owner);
            } catch (reason) {
              step.pqContext?.abandon?.();
              step.pqContext?.rootKey.fill(0);
              step.messageKey.fill(0);
              throw reason;
            }
            owner.step = step;
            owner.sealer = createMessageChunkSealer(
              step.messageKey,
              step.header,
              step.pqContext,
              module,
              message.cellBindings,
            );
            return step;
          })
          .catch((error: unknown) => {
            discard(owner, "cancelled");
            throw error;
          }),
      };
      entries.set(k, owner);
      lease.retired?.addEventListener("abort", retired, { once: true });
      entry = owner;
    }
    if (entry.root !== message.merkleRootHex)
      throw Error("Pending message root changed");
    const step = await waitWithTransferAbort(entry.ready, signal);
    ensureLive(entry);
    if (!step.pqContext) throw Error("Pending message lacks a named prekey");
    const copy = Uint8Array.from(step.messageKey);
    borrowed.set(copy, entry);
    return {
      messageKey: copy,
      header: { ...step.header, dhPub: Uint8Array.from(step.header.dhPub) },
      pqContext: {
        rootKey: Uint8Array.from(step.pqContext.rootKey),
        binding: Uint8Array.from(step.pqContext.binding),
        rootSuite: step.pqContext.rootSuite,
        epoch: step.pqContext.epoch,
      },
    };
  };
}

export function transferSealer(
  messageKey: Uint8Array,
  header: RatchetHeader,
  context: PqMessageKeyContext | null,
  module: LibCrypto,
  bindings: TransferCellBindings,
): TransferChunkSealer {
  const entry = borrowed.get(messageKey);
  if (!entry)
    return createMessageChunkSealer(
      messageKey,
      header,
      context,
      module,
      bindings,
    );
  ensureLive(entry);
  if (!entry.sealer) throw Error("Pending message lacks a sealer");
  const sealer = entry.sealer;
  let released = false;
  return {
    recoveryStart() {
      ensureLive(entry);
      if (released) throw Error("Outbound attempt has ended");
      return sealer.recoveryStart?.() ?? null;
    },
    async seal(chunk, root, index) {
      ensureLive(entry);
      if (released) throw Error("Outbound attempt has ended");
      let frame: Uint8Array;
      try {
        frame = await sealer.seal(chunk, root, index);
      } catch (reason) {
        ensureLive(entry);
        throw reason;
      }
      // A receipt, cancellation or reauthentication can arrive during the hash.
      ensureLive(entry);
      if (released) throw Error("Outbound attempt has ended");
      return frame;
    },
    wipe() {
      released = true;
    },
  };
}
