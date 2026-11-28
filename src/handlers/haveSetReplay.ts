import { getDBAllChunkLeafHashes, getDBMessageData } from "../db/api";
import { crypto_hash_sha512_BYTES } from "../cryptography/interfaces";
import { createChunkReceiptToken } from "../utils/receiptToken";
import { hexToUint8Array } from "../utils/uint8array";
import {
  RECEIPT_REPLAY_BATCH_SIZE,
  sendReceiptFrame,
  sendReceiptFramesPaced,
} from "./receiptFrame";

import type { ReceiptSendChannel } from "./receiptFrame";
import type { ReceiveSenderScope } from "../db/types";

/** Where the replay reads what this device holds; production uses the worker. */
export interface HaveSetReplayDependencies {
  readonly getLeafHashes?: typeof getDBAllChunkLeafHashes;
  readonly getMessageData?: typeof getDBMessageData;
}

/**
 * Resume-on-reconnect, receiver side: on the new per-message channel of a
 * transfer this device was receiving, send the receipt of every chunk it
 * already holds, and the terminal receipt when it holds the whole message, so
 * the sender rebuilds its acknowledgements and sends only what is missing.
 * Only the sender of that transfer is answered: the worker returns the
 * have-set of a root only when it was received in `sender.roomId` from
 * `sender.fromPeerPublicKey`. Paced in batches (sendReceiptFramesPaced).
 *
 * Returns how many receipt frames it put on the channel, every one counted as
 * it is sent: the count the capability echo carries
 * (sendImmediateResumeCapability). A read that fails, or a channel that
 * closes, ends the replay; the count is then what went out before it.
 */
export const replayHaveSet = async (
  channel: ReceiptSendChannel,
  merkleRoot: Uint8Array,
  merkleRootHex: string,
  sender: ReceiveSenderScope,
  dependencies: HaveSetReplayDependencies = {},
): Promise<number> => {
  let sent = 0;
  const counting: ReceiptSendChannel = {
    get readyState() {
      return channel.readyState;
    },
    get bufferedAmount() {
      return channel.bufferedAmount;
    },
    send: (data) => {
      channel.send(data);
      sent += 1;
    },
  };
  try {
    await replay(counting, merkleRoot, merkleRootHex, sender, dependencies);
  } catch (error) {
    console.error(error);
  }
  return sent;
};

const replay = async (
  channel: ReceiptSendChannel,
  merkleRoot: Uint8Array,
  merkleRootHex: string,
  sender: ReceiveSenderScope,
  dependencies: HaveSetReplayDependencies,
): Promise<void> => {
  const getLeafHashes = dependencies.getLeafHashes ?? getDBAllChunkLeafHashes;
  const getMessageData = dependencies.getMessageData ?? getDBMessageData;
  const stored = await getLeafHashes(merkleRootHex, sender);
  if (stored.length === 0) return;

  let receiptBatch: Uint8Array[] = [];
  for (const { chunkIndex, leafHash } of stored) {
    if (leafHash?.length !== crypto_hash_sha512_BYTES * 2) continue;
    receiptBatch.push(
      await createChunkReceiptToken(
        merkleRoot,
        chunkIndex,
        hexToUint8Array(leafHash),
      ),
    );
    if (receiptBatch.length === RECEIPT_REPLAY_BATCH_SIZE) {
      if (!(await sendReceiptFramesPaced(channel, receiptBatch))) return;
      receiptBatch = [];
    }
  }
  if (
    receiptBatch.length > 0 &&
    !(await sendReceiptFramesPaced(channel, receiptBatch))
  )
    return;

  // If this device already holds the whole message, re-emit the final
  // message-hash receipt too, so the sender reaches completion and closes
  // cleanly.
  const md = await getMessageData(merkleRootHex);
  if (
    md &&
    md.roomId === sender.roomId &&
    md.fromPeerPublicKey === sender.fromPeerPublicKey &&
    md.totalSize > 0 &&
    md.savedSize === md.totalSize &&
    md.hash.length === crypto_hash_sha512_BYTES * 2
  )
    sendReceiptFrame(channel, hexToUint8Array(md.hash));
};
