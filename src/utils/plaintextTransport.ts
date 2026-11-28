/**
 * Where the SDK tolerates a plaintext transport: plain `http:` for its WASM
 * (cryptography/wasmLoader.ts) and plain `ws:` for signaling
 * (signalingServerBoundary.ts). Off loopback and off the page's own host the
 * traffic would cross a network unencrypted, and a network attacker on a
 * plain signaling socket becomes the signaling server.
 */

/**
 * Scheme, host (with any port) and host name of the document running this
 * code (in a worker, of the worker's script URL). Node and Bun have none. The
 * URL standard gives a non-special scheme such as capacitor: an opaque
 * `origin`, so the parts are compared rather than `origin`.
 */
export const runningPageLocation = (): {
  protocol: string;
  host: string;
  hostname: string;
} | null => {
  const location = (
    globalThis as {
      location?: { protocol?: unknown; host?: unknown; hostname?: unknown };
    }
  ).location;
  if (
    typeof location?.protocol !== "string" ||
    typeof location.host !== "string" ||
    typeof location.hostname !== "string" ||
    location.host === ""
  )
    return null;
  return {
    protocol: location.protocol,
    host: location.host,
    hostname: location.hostname,
  };
};

/**
 * A loopback name or address, as the URL parser canonicalizes it: localhost,
 * 127.0.0.0/8 in dotted decimal, or [::1].
 */
export const isLoopbackHostname = (hostname: string): boolean =>
  hostname === "localhost" ||
  hostname === "[::1]" ||
  /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);

/**
 * True when a plaintext connection to this URL's host is tolerated: the host
 * is loopback, or it is the running page's own host name (a page served over
 * plain HTTP from that host already trusts the network path to it).
 */
export const isPlaintextHostTolerated = (url: URL): boolean => {
  if (isLoopbackHostname(url.hostname)) return true;
  const page = runningPageLocation();
  return page !== null && page.hostname === url.hostname;
};
