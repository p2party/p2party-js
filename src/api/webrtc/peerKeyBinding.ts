import { notePeerKeyConflict } from "../../reducers/roomSlice";
import { hasProvenEdgeAuthentication } from "./remoteTransportChange";

import type { IRTCPeerConnection } from "./interfaces";

/**
 * The one rule for a key the signaling server names for a peer.
 *
 * Every (peer id, key) pair in a server frame is the server's word alone.
 * While an edge for (room, peer id) has proven authentication (a live
 * ratchet, or its gate open under its own lease), no server frame may change
 * the key recorded for that peer id, tear that edge down, or build a second
 * connection for that peer id under another key. A frame is refused when it
 * names another key for that peer id, or names that edge's key under another
 * peer id (which would retire the edge as an alias of the same identity:
 * handleConnectToPeer). The signaling server derives a peer id from its key,
 * so an honest one names neither. The application is told once per (room,
 * peer id, offered key) through the room's `peerKeyConflicts`. A frame naming
 * the authenticated pair, and any frame about a peer id and key with no
 * authenticated edge, is not affected.
 *
 * It runs where every server frame passes, before the frame is handled
 * (handleWebSocketMessage), and again where a frame's effect lands after an
 * await, because the edge can finish its handshake while the frame waits:
 * inside the room/peer critical section of the two queries that build or tear
 * down a transport (setDescriptionQuery, webrtcBaseQuery) and right before a
 * membership snapshot is recorded.
 *
 * Returns true when the frame must be dropped.
 */
export const refusesPeerKeyChange = (
  dispatch: (action: ReturnType<typeof notePeerKeyConflict>) => unknown,
  peerConnections: readonly IRTCPeerConnection[],
  roomId: string,
  peerId: string,
  offeredPublicKey: string,
): boolean => {
  const edge = peerConnections.find(
    (connection) =>
      connection.roomId === roomId &&
      (connection.withPeerId === peerId) !==
        (connection.withPeerPublicKey === offeredPublicKey) &&
      connection.connectionState !== "closed" &&
      hasProvenEdgeAuthentication(connection, roomId, connection.withPeerId),
  );
  if (!edge) return false;
  console.warn(
    `Ignoring a signaling frame that names peer ${peerId} with a key other than the one authenticated in ${roomId}`,
  );
  dispatch(
    notePeerKeyConflict({
      roomId,
      peerId,
      offeredPublicKey,
      authenticatedPeerId: edge.withPeerId,
      authenticatedPublicKey: edge.withPeerPublicKey,
    }),
  );
  return true;
};

/** One (room, peer id, key) a server frame names. */
export interface ServerNamedPeerKey {
  roomId: string;
  peerId: string;
  peerPublicKey: string;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

const named = (
  roomId: unknown,
  peerId: unknown,
  peerPublicKey: unknown,
): ServerNamedPeerKey[] =>
  typeof roomId === "string" &&
  typeof peerId === "string" &&
  typeof peerPublicKey === "string"
    ? [{ roomId, peerId, peerPublicKey }]
    : [];

/**
 * Every (room, peer id, key) a parsed server frame names: the sender of a
 * `description` or `connection`, each member of a `peers` roster (delta or
 * snapshot), and the requester of a `peerConnection` introduction. A
 * `candidate` names no key. Fields that are not strings name nothing here;
 * the frame's own validation refuses them.
 */
export const serverNamedPeerKeys = (frame: unknown): ServerNamedPeerKey[] => {
  if (!isRecord(frame)) return [];
  switch (frame.type) {
    case "description":
    case "connection":
      return named(frame.roomId, frame.fromPeerId, frame.fromPeerPublicKey);
    case "peers":
      return Array.isArray(frame.peers)
        ? frame.peers.flatMap((peer: unknown) =>
            isRecord(peer) ? named(frame.roomId, peer.id, peer.publicKey) : [],
          )
        : [];
    case "peerConnection":
      return isRecord(frame.peer)
        ? named(frame.roomId, frame.peer.id, frame.peer.publicKey)
        : [];
    default:
      return [];
  }
};

/**
 * True when a parsed server frame names another key for any peer whose edge
 * has authenticated; each such (room, peer id, key) is reported.
 */
export const frameNamesAnotherAuthenticatedKey = (
  dispatch: (action: ReturnType<typeof notePeerKeyConflict>) => unknown,
  peerConnections: readonly IRTCPeerConnection[],
  frame: unknown,
): boolean => {
  let refused = false;
  for (const { roomId, peerId, peerPublicKey } of serverNamedPeerKeys(frame))
    if (
      refusesPeerKeyChange(
        dispatch,
        peerConnections,
        roomId,
        peerId,
        peerPublicKey,
      )
    )
      refused = true;
  return refused;
};
