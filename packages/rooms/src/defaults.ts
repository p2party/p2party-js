/**
 * The servers a browser uses until the application names others, for named
 * rooms and peer-hosted rooms alike, and the one way to hand a lookup list
 * to `RTCPeerConnection`. Small and free of side effects: a page imports it
 * from `@p2party/rooms` without loading the room.
 */

/** The signaling server a browser uses until Settings names another. */
export const DEFAULT_SIGNALING_URL = "wss://signaling.p2party.com/ws";

/** The address lookup (STUN) server a browser uses until told otherwise.
 * One server: several slow ICE gathering down. */
export const DEFAULT_STUN_URLS: readonly string[] = [
  "stun:stun.p2party.com:3478",
];

/** The ICE servers of a lookup list, or none. */
export function iceConfig(urls: readonly string[]): RTCConfiguration {
  return { iceServers: urls.length ? [{ urls: [...urls] }] : [] };
}
