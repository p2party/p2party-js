import { sha256Sync } from "../cryptography/sha256Sync";
import { PEER_ID_DERIVATION } from "./constants";
import { isCanonicalEd25519Identity } from "./identityRole";
import { hexToUint8Array } from "./uint8array";

const PREFIX = new TextEncoder().encode(`${PEER_ID_DERIVATION.tag}\0`);
const CANONICAL_PEER_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The peer id of an identity key (PEER_ID_DERIVATION), or undefined for a key
 * that is not 64 lowercase hexadecimal characters. Synchronous, so a pair can
 * be refused before any await; nothing is cached.
 */
export const peerIdOfKey = (publicKey: unknown): string | undefined => {
  if (!isCanonicalEd25519Identity(publicKey)) return undefined;
  const input = new Uint8Array(PREFIX.length + 32);
  input.set(PREFIX);
  input.set(hexToUint8Array(publicKey), PREFIX.length);
  const bytes = sha256Sync(input).subarray(0, PEER_ID_DERIVATION.bytes);
  const { version, variant } = PEER_ID_DERIVATION;
  bytes[version.index] = (bytes[version.index] & version.keep) | version.set;
  bytes[variant.index] = (bytes[variant.index] & variant.keep) | variant.set;
  const hex = Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};

/**
 * True when `peerId` is the peer id derived from `publicKey`. The rule for
 * every (peer id, key) pair a signaling server names (peerKeyBinding): the
 * server derives a peer id from its key, so a pair that fails is a lie. It is
 * not an authenticator: the handshake proves who holds the key.
 */
export const isDerivedPeerPair = (
  peerId: unknown,
  publicKey: unknown,
): boolean => typeof peerId === "string" && peerIdOfKey(publicKey) === peerId;

/** 8-4-4-4-12 lowercase hexadecimal, any version: the shape a record keeps. */
export const isCanonicalPeerId = (value: unknown): value is string =>
  typeof value === "string" && CANONICAL_PEER_ID.test(value);
