import type { IRTCPeerConnection } from "./interfaces";

export const isRoomPeerConnection = (
  connection: IRTCPeerConnection,
  roomId: string,
  peerId: string,
): boolean =>
  connection.roomId === roomId && connection.withPeerId === peerId;

export const findRoomPeerConnectionIndex = (
  connections: IRTCPeerConnection[],
  roomId: string,
  peerId: string,
): number =>
  connections.findIndex((connection) =>
    isRoomPeerConnection(connection, roomId, peerId),
  );

export const findRoomPeerConnection = (
  connections: IRTCPeerConnection[],
  roomId: string,
  peerId: string,
): IRTCPeerConnection | undefined => {
  const index = findRoomPeerConnectionIndex(connections, roomId, peerId);
  return index < 0 ? undefined : connections[index];
};

/**
 * A peerId is derived from the Ed25519 public key (peerIdOfKey), and every
 * edge is built for a pair that passes that rule (handleConnectToPeer), so two
 * transports with one key have one peerId. Return transports in this room
 * which claim the same identity under a different peerId anyway, so callers
 * can replace them before a second live ratchet owner is created.
 */
export const findRoomIdentityAliases = (
  connections: IRTCPeerConnection[],
  roomId: string,
  peerId: string,
  peerPublicKey: string,
): IRTCPeerConnection[] =>
  connections.filter(
    (connection) =>
      connection.roomId === roomId &&
      connection.withPeerPublicKey === peerPublicKey &&
      connection.withPeerId !== peerId,
  );
