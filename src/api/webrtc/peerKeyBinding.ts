import { notePeerKeyConflict } from "../../reducers/roomSlice";
import { isCanonicalEd25519Identity } from "../../utils/identityRole";
import { isUUID } from "../../utils/formatValidation";
import { MAX_SIGNALING_ROOM_PEERS } from "../../utils/signalingBounds";
import {
  isCanonicalPeerId,
  isDerivedPeerPair,
  peerIdOfKey,
} from "../../utils/peerIdentity";

import type { ManagedRoom } from "../../reducers/roomSlice";

/**
 * The one rule for a (peer id, key) pair a signaling server names: the peer
 * id must be the one derived from the key (peerIdOfKey, the derivation the
 * server itself uses). It holds whatever edges exist and whatever state they
 * are in, so nothing has to remember what a server said before.
 *
 * A server frame naming a pair that fails is dropped whole where every frame
 * enters (handleWebSocketMessage), before any handler runs. The same rule is
 * applied, before any await, where a pair enters the transport layer (the
 * connect and description queries) and at the one writer of an edge's key
 * (handleConnectToPeer), so no internal caller can build an edge for a pair
 * that fails it either.
 *
 * What it rests on: finding a second key with a given peer id is a
 * second-preimage search on 122 bits of SHA-256. What it does not give: the
 * derivation is public, so it says nothing about who holds the key; the
 * handshake proves that.
 */

/** One (room, peer id, key) a server frame names, as the frame has them. */
export interface ServerNamedPeerPair {
  roomId: unknown;
  peerId: unknown;
  peerPublicKey: unknown;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

/**
 * Every (room, peer id, key) a parsed server frame names: the sender of a
 * `description` or `connection`, each member of a `peers` roster (delta or
 * snapshot), and the requester of a `peerConnection` introduction. A
 * `candidate` or `peerLeft` names no key. Undefined for a `peers` roster
 * longer than MAX_SIGNALING_ROOM_PEERS, which is refused before it is read.
 */
export const serverNamedPeerPairs = (
  frame: unknown,
): ServerNamedPeerPair[] | undefined => {
  if (!isRecord(frame)) return [];
  switch (frame.type) {
    case "description":
    case "connection":
      return [
        {
          roomId: frame.roomId,
          peerId: frame.fromPeerId,
          peerPublicKey: frame.fromPeerPublicKey,
        },
      ];
    case "peers":
      if (!Array.isArray(frame.peers)) return [];
      if (frame.peers.length > MAX_SIGNALING_ROOM_PEERS) return undefined;
      return frame.peers.map((peer: unknown) => ({
        roomId: frame.roomId,
        peerId: isRecord(peer) ? peer.id : undefined,
        peerPublicKey: isRecord(peer) ? peer.publicKey : undefined,
      }));
    case "peerConnection":
      return [
        {
          roomId: frame.roomId,
          peerId: isRecord(frame.peer) ? frame.peer.id : undefined,
          peerPublicKey: isRecord(frame.peer)
            ? frame.peer.publicKey
            : undefined,
        },
      ];
    default:
      return [];
  }
};

// Logged once per recorded pair, and never with server text in it.
const REFUSED_PAIR_WARNING =
  "p2party: refused a signaling frame naming a peer id that is not derived from its key";

/**
 * True when a parsed server frame must be dropped: it names a pair whose peer
 * id is not derived from its key, or a roster longer than a room can be.
 *
 * The application is told through the room's `peerKeyConflicts`: the first
 * such pair of the frame whose room, peer id and key are all well formed (a
 * UUID room this client is in, a canonical peer id, a canonical identity key)
 * and not yet recorded there is recorded, with the peer id its key does
 * derive to. A refused frame therefore costs at most one dispatch, every
 * stored field has a fixed length (36, 64 and 36 characters), and a pair that
 * is merely malformed, which its frame's own validation refuses anyway,
 * records nothing.
 */
export const refusesServerFrame = (
  dispatch: (action: ReturnType<typeof notePeerKeyConflict>) => unknown,
  rooms: () => readonly ManagedRoom[],
  frame: unknown,
): boolean => {
  const pairs = serverNamedPeerPairs(frame);
  if (pairs === undefined) return true;
  let refused = false;
  let recorded = false;
  for (const { roomId, peerId, peerPublicKey } of pairs) {
    if (isDerivedPeerPair(peerId, peerPublicKey)) continue;
    refused = true;
    if (
      recorded ||
      !isUUID(roomId) ||
      !isCanonicalPeerId(peerId) ||
      !isCanonicalEd25519Identity(peerPublicKey)
    )
      continue;
    const room = rooms().find((candidate) => candidate.id === roomId);
    if (
      !room ||
      room.peerKeyConflicts?.some(
        (conflict) =>
          conflict.peerId === peerId &&
          conflict.offeredPublicKey === peerPublicKey,
      )
    )
      continue;
    recorded = true;
    console.warn(REFUSED_PAIR_WARNING);
    dispatch(
      notePeerKeyConflict({
        roomId: room.id,
        peerId,
        offeredPublicKey: peerPublicKey,
        offeredKeyPeerId: peerIdOfKey(peerPublicKey)!,
      }),
    );
  }
  return refused;
};
