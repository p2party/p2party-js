/**
 * Which relay addresses a signaling server may hand this client.
 *
 * The server chooses the TURN servers it issues credentials for, so a hostile
 * one could aim this browser's TURN allocations at loopback or at hosts on
 * the user's own network: the WebRTC request-forgery and port-probe
 * primitive, limited to STUN/TURN bytes. When the signaling host is itself on
 * the public network, a TURN URL whose host is an IP literal in a loopback,
 * link-local, private (RFC 1918), unique-local or unspecified range is
 * dropped. A local stack (signaling on loopback or a private address) keeps
 * them, since its relay is local too. Host names are kept: what one resolves
 * to is not known here.
 *
 * Remote candidates relayed by the server are not filtered: two peers on one
 * LAN connect directly through exactly such private host candidates.
 */

const parseIpv4 = (hostname: string): number[] | null => {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  if (!match) return null;
  const octets = match.slice(1).map(Number);
  return octets.every((octet) => octet <= 255) ? octets : null;
};

const isLocalIpv4 = ([a, b]: number[]): boolean =>
  a === 0 || // unspecified, "this network"
  a === 127 || // loopback
  a === 10 || // RFC 1918
  (a === 172 && b >= 16 && b <= 31) || // RFC 1918
  (a === 192 && b === 168) || // RFC 1918
  (a === 169 && b === 254); // link-local

/** The eight 16-bit groups of a bracketed, URL-canonical IPv6 literal. */
const parseIpv6 = (hostname: string): number[] | null => {
  if (!hostname.startsWith("[") || !hostname.endsWith("]")) return null;
  const body = hostname.slice(1, -1);
  const halves = body.split("::");
  if (halves.length > 2) return null;
  const groups = (part: string): number[] =>
    part === "" ? [] : part.split(":").map((group) => parseInt(group, 16));
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 0) return null;
  const all = [...head, ...Array<number>(missing).fill(0), ...tail];
  return all.every((group) => Number.isInteger(group) && group <= 0xffff)
    ? all
    : null;
};

const isLocalIpv6 = (groups: number[]): boolean => {
  const allZeroBefore = (index: number): boolean =>
    groups.slice(0, index).every((group) => group === 0);
  if (allZeroBefore(8)) return true; // ::, unspecified
  if (allZeroBefore(7) && groups[7] === 1) return true; // ::1, loopback
  if ((groups[0] & 0xffc0) === 0xfe80) return true; // fe80::/10, link-local
  if ((groups[0] & 0xfe00) === 0xfc00) return true; // fc00::/7, unique-local
  if (allZeroBefore(5) && groups[5] === 0xffff)
    // ::ffff:0:0/96, an IPv4 address mapped into IPv6
    return isLocalIpv4([
      groups[6] >> 8,
      groups[6] & 0xff,
      groups[7] >> 8,
      groups[7] & 0xff,
    ]);
  return false;
};

/**
 * True when `hostname`, as the URL parser canonicalizes a host, is an IP
 * literal in a loopback, link-local, private, unique-local or unspecified
 * range.
 */
export const isLocalNetworkIpLiteral = (hostname: string): boolean => {
  const ipv4 = parseIpv4(hostname);
  if (ipv4) return isLocalIpv4(ipv4);
  const ipv6 = parseIpv6(hostname);
  return ipv6 !== null && isLocalIpv6(ipv6);
};

/** The canonical host of a `turn:` or `turns:` URI, or null if it has none. */
const turnUrlHostname = (turnUrl: string): string | null => {
  const authority = turnUrl.replace(/^turns?:/u, "").split("?", 1)[0];
  // An IPv6 literal is bracketed; anything else ends at its port separator.
  const host = authority.startsWith("[")
    ? authority.slice(0, authority.indexOf("]") + 1)
    : authority.split(":", 1)[0];
  if (host === "") return null;
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return null;
  }
};

/** Whether the signaling server is itself on loopback or a local network. */
const isLocalSignalingHost = (signalingServerUrl: string): boolean => {
  let hostname: string;
  try {
    hostname = new URL(signalingServerUrl).hostname;
  } catch {
    return false;
  }
  return hostname === "localhost" || isLocalNetworkIpLiteral(hostname);
};

/**
 * The TURN URLs of a server-issued bundle this client may use, given the
 * signaling server that issued them (see the module comment).
 */
export const relayUrlsForSignalingHost = (
  urls: readonly string[],
  signalingServerUrl: string,
): string[] => {
  if (isLocalSignalingHost(signalingServerUrl)) return [...urls];
  return urls.filter((url) => {
    // A URL with no host this parser can read is no usable relay either.
    const hostname = turnUrlHostname(url);
    return hostname !== null && !isLocalNetworkIpLiteral(hostname);
  });
};
