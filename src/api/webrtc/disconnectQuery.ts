import { deleteDB } from "../../db/api";
import { clearRetiredPeerSocketGenerationsExcept } from "./peerSocketGeneration";

import type { BaseQueryFn } from "@reduxjs/toolkit/query";
import type {
  IRTCDataChannel,
  IRTCPeerConnection,
  RTCDisconnectParams,
  DisconnectPeerTransport,
} from "./interfaces";

export interface RTCDisconnectParamsExtension extends RTCDisconnectParams {
  peerConnections: IRTCPeerConnection[];
  dataChannels: IRTCDataChannel[];
  disconnectPeer: DisconnectPeerTransport;
}

const webrtcDisconnectQuery: BaseQueryFn<
  RTCDisconnectParamsExtension,
  undefined
> = async ({ alsoDeleteDB, peerConnections, dataChannels, disconnectPeer }) => {
  for (let i = dataChannels.length - 1; i >= 0; i--) {
    const channel = dataChannels[i];
    channel.releaseProtocolResources?.();
    channel.onopen = null;
    channel.onclose = null;
    channel.onerror = null;
    channel.onclosing = null;
    channel.onmessage = null;
    channel.onbufferedamountlow = null;
    if (channel.readyState !== "closed") channel.close();
    dataChannels.splice(i, 1);
  }

  const peerIds = [
    ...new Set(peerConnections.map((connection) => connection.withPeerId)),
  ];
  for (const peerId of peerIds) await disconnectPeer({ peerId });
  // Every room is left.
  clearRetiredPeerSocketGenerationsExcept(new Set());

  if (alsoDeleteDB) await deleteDB();

  return { data: undefined };
};

export default webrtcDisconnectQuery;
