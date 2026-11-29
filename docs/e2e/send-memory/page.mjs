import {
  p2party,
  setWasmSourceUrl,
  DEFAULT_ROOM_POLICY_V1,
} from "../../../lib/index.mjs";

const sdk = p2party;
const lookup = (url) =>
  sdk.store.getState().rooms.find((room) => room.url === url);
const keepHandles = [];
const keptFailures = [];
window.chatTest = {
  peers(url) {
    return lookup(url).peers;
  },
  selectOfflinePeer(url, peer) {
    const roomId = lookup(url).id;
    sdk.store.dispatch({
      type: "rooms/setKnownRoomPeers",
      payload: { roomId, peers: [peer] },
    });
    sdk.store.dispatch({
      type: "rooms/setChannel",
      payload: { roomId, label: "main", peerId: peer.peerId },
    });
  },
  heldDeliveryErrors() {
    return keptFailures.filter((error) => error.name === "MessageDeliveryError")
      .length;
  },
  connect(url, endpoint) {
    setWasmSourceUrl(new URL("/crypto.wasm", location.origin));
    return sdk.connect(
      url,
      endpoint,
      { iceServers: [] },
      { policy: DEFAULT_ROOM_POLICY_V1 },
    );
  },
  ready(url) {
    return Object.values(lookup(url)?.handshakeStatusByPeer ?? {}).some(
      (entry) => entry.status === "authenticated",
    );
  },
  join(url) {
    const room = lookup(url);
    for (const { peerId } of room.peers)
      sdk.store.dispatch({
        type: "rooms/setChannel",
        payload: { roomId: room.id, label: "main", peerId },
      });
  },
  async send(url, label) {
    const handle = sdk.sendMessage(label, "main", lookup(url).id);
    keepHandles.push(handle);
    try {
      const result = await handle.done;
      return result.outcomes.some((outcome) => outcome.status === "delivered")
        ? null
        : "Missing delivery receipt";
    } catch (failure) {
      keptFailures.push(failure);
      return (
        failure?.result?.outcomes
          ?.map((o) => o.reason?.message ?? o.reason ?? o.status)
          .join(", ") ||
        failure?.message ||
        String(failure)
      );
    }
  },
};
