import { MAX_SIGNALING_ROOM_PEERS } from "../../utils/signalingBounds";

import type { Peer } from "../../reducers/roomSlice";
import type { IRTCPeerConnection } from "./interfaces";

/**
 * Enforce one cumulative edge budget across Redux roster state and concrete
 * transports, including PCs inserted while their WASM initialization awaits.
 * Each open peer transport owns one receive heap. All rooms in this page
 * share four send heaps. Identity operations add temporary heaps, and each
 * standalone session owns one until destroy(). At about 124 memories per
 * desktop Chromium renderer in our test, one 64-edge room fits the heap
 * budget. Android's estimated 16 slots leave at most 12 edges before other
 * allocations. The protocol's 64-peer limit is not a mobile capacity claim.
 *
 * Callers run this under the stable room-configuration mutex immediately
 * before registry insertion, making concurrent identities observe each other.
 */
export const assertRoomEdgeBudget = (
  roomId: string,
  peers: readonly Peer[],
  peerConnections: readonly IRTCPeerConnection[],
  candidatePublicKey: string,
): void => {
  const identities = new Set(peers.map((peer) => peer.peerPublicKey));
  for (const connection of peerConnections) {
    if (connection.roomId === roomId)
      identities.add(connection.withPeerPublicKey);
  }
  identities.add(candidatePublicKey);

  if (identities.size > MAX_SIGNALING_ROOM_PEERS)
    throw new Error("WebRTC room edge budget is exhausted");
};
