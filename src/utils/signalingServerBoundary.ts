import { isPlaintextHostTolerated } from "./plaintextTransport";

/**
 * wss: to any host. Plain ws: only where plain HTTP is already tolerated for
 * the WASM (plaintextTransport): a loopback host or the running page's own
 * host. Anywhere else a network attacker on the socket would see SDP, ICE,
 * identities and room locators and could answer as the server.
 */
const parseSignalingServerUrl = (value: string): URL => {
  const url = new URL(value);
  if (url.protocol !== "ws:" && url.protocol !== "wss:")
    throw new Error("Signaling server URL must use ws: or wss:");
  if (url.protocol === "ws:" && !isPlaintextHostTolerated(url))
    throw new Error(
      "Plain ws: signaling is accepted only on a loopback host or this page's own host; use wss:",
    );
  if (url.searchParams.has("publickey"))
    throw new Error("The signaling URL must not contain a public key");
  return url;
};

export const canonicalSignalingServerUrl = (value: string): string =>
  parseSignalingServerUrl(value).toString();

export interface SignalingServerSelection {
  requestedServerUrl: string;
  currentServerUrl: string;
  hasActiveRooms: boolean;
  isConnected: boolean;
  isEstablishingConnection: boolean;
}

/** Enforce the SDK's one-server provenance for every retained active room. */
export const selectSignalingServerUrl = ({
  requestedServerUrl,
  currentServerUrl,
  hasActiveRooms,
  isConnected,
  isEstablishingConnection,
}: SignalingServerSelection): string => {
  const requested = canonicalSignalingServerUrl(requestedServerUrl);
  if (
    (hasActiveRooms || isConnected || isEstablishingConnection) &&
    canonicalSignalingServerUrl(currentServerUrl) !== requested
  )
    throw new Error(
      "Cannot join a room through a different active signaling server",
    );
  return requested;
};
