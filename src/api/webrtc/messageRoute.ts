import type { IRTCPeerConnection } from "./interfaces";

// The SDK refreshes ICE servers on a live connection but never changes its
// transport policy. A new connection is required to switch that policy.
export function isRelayTransport(peer: IRTCPeerConnection): boolean {
  return (
    peer.createdRelayOnly === true &&
    peer.getConfiguration().iceTransportPolicy === "relay"
  );
}

// Stored in the existing claim binding so a tab running an older SDK cannot
// acquire a relay-only message using its ordinary room-policy encoding.
export function outboxPolicyBinding(
  policyHex: string,
  relayOnly?: boolean,
): string {
  return relayOnly ? policyHex + ":relay" : policyHex;
}
