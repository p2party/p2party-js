/**
 * The signed descriptor an operator publishes for its server: its roles,
 * its suggested peers and its signature, and the rules a browser checks.
 */
import { DOOR_PROTOCOL_VERSION, RELAY_GRANT_PATH } from "./wire";
import { fromBase64Url } from "./base64url";
import { canonicalIp } from "./ip";

const hour = 3600000;
/** The most origins a directory names, and the most peers a descriptor suggests. */
export const MAX_DIRECTORY_PEERS = 32;
type Endpoint = { url: string };
export type DirectoryRoles = {
  signal?: Endpoint;
  introduce?: Endpoint & { seats: number };
  lookup?: { urls: string[] };
  relay?: {
    url: string;
    urls: string[];
    /**
     * The relay's public IP addresses, each in its one canonical text
     * ({@link relayAddresses}): a member can tell from them a candidate of
     * this relay that a peer announces as its own (the M3 relay check).
     */
    addresses: string[];
    bytesPerSecond: number;
    grantSeconds: number;
    grants: ("account" | "local-seat")[];
  };
  witness?: Endpoint;
  ledger?: Endpoint & { chainId: string };
};
type DescriptorBody = {
  v: 1;
  origin: string;
  operator: { name: string; contact: string; key: string };
  software: { version: string; protocol: number };
  roles: DirectoryRoles;
  peers: string[];
  issuedAt: number;
};
export type ServerDescriptor = DescriptorBody & { signature: string };

export function httpsOrigin(s: unknown): s is string {
  if (typeof s !== "string" || s.length > 512 || !URL.canParse(s)) return false;
  const u = new URL(s);
  return u.protocol === "https:" && u.origin === s;
}
function exact(
  value: unknown,
  fields: string,
): value is Record<string, unknown> {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).sort().join() === fields
  );
}
function text(value: unknown, max: number): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= max &&
    value.trim() === value &&
    // eslint-disable-next-line no-control-regex -- The wire format excludes ASCII controls.
    !/[\x00-\x1f\x7f]/.test(value)
  );
}
function endpoint(value: unknown, scheme: string) {
  if (!text(value, 512) || !URL.canParse(value)) return false;
  const u = new URL(value);
  return (
    u.protocol === scheme && !u.username && !u.password && !u.search && !u.hash
  );
}
function iceList(value: unknown, relay: boolean) {
  if (!Array.isArray(value) || !value.length || value.length > 16) return false;
  return value.every((url) => {
    if (!text(url, 512)) return false;
    const match =
      /^(stun|stuns|turn|turns):([a-z0-9.-]+|\[[0-9a-f:]+\])(?::([1-9][0-9]{0,4}))?(?:\?transport=(tcp|udp))?$/i.exec(
        url,
      );
    return (
      !!match &&
      (relay
        ? /^turns?$/.test(match[1])
        : /^stuns?$/.test(match[1]) && !match[4]) &&
      (!match[3] || Number(match[3]) <= 65535) &&
      !(match[1] === "turns" && match[4] === "udp")
    );
  });
}
/**
 * One to four distinct IP addresses, each in the one text `canonicalIp`
 * gives it: IPv4 in dotted decimal; IPv6 in lower case, compressed as
 * RFC 5952 says and as a URL writes a host, without brackets. A zone index,
 * an IPv4-mapped IPv6 address (its IPv4 form is the address), any other
 * spelling of an address, and a host name are refused. p2party-server
 * publishes the relay role's `addresses` by the same rules.
 */
export function relayAddresses(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length >= 1 &&
    value.length <= 4 &&
    new Set(value).size === value.length &&
    value.every(
      (address) =>
        typeof address === "string" &&
        !address.includes("%") &&
        canonicalIp(address) === address,
    )
  );
}
function positive(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}
function validRoles(roles: unknown, origin: string) {
  if (!roles || typeof roles !== "object" || Array.isArray(roles)) return false;
  return Object.entries(roles).every(([role, item]) => {
    switch (role) {
      case "signal":
        return exact(item, "url") && endpoint(item.url, "wss:");
      case "witness":
        return exact(item, "url") && endpoint(item.url, "https:");
      case "introduce":
        return (
          exact(item, "seats,url") &&
          endpoint(item.url, "https:") &&
          positive(item.seats)
        );
      case "ledger":
        return (
          exact(item, "chainId,url") &&
          endpoint(item.url, "https:") &&
          typeof item.chainId === "string" &&
          /^0x[0-9a-f]{64}$/.test(item.chainId)
        );
      case "lookup":
        return exact(item, "urls") && iceList(item.urls, false);
      case "relay":
        return (
          exact(
            item,
            "addresses,bytesPerSecond,grantSeconds,grants,url,urls",
          ) &&
          relayAddresses(item.addresses) &&
          item.url === origin + RELAY_GRANT_PATH &&
          Array.isArray(item.grants) &&
          item.grants[0] === "account" &&
          (item.grants.length === 1 ||
            (item.grants.length === 2 &&
              item.grants[1] === "local-seat" &&
              Object.hasOwn(roles, "introduce"))) &&
          iceList(item.urls, true) &&
          positive(item.bytesPerSecond) &&
          positive(item.grantSeconds)
        );
      default:
        return false;
    }
  });
}

// The descriptor schema contains only strings, safe integers, arrays and objects.
// Sorting keys by UTF-16 code units agrees with canonical JSON for this subset.
export function canonicalDirectoryJSON(value: unknown): string {
  if (Array.isArray(value))
    return "[" + value.map(canonicalDirectoryJSON).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return (
      "{" +
      Object.keys(record)
        .sort()
        .map(
          (key) =>
            JSON.stringify(key) + ":" + canonicalDirectoryJSON(record[key]),
        )
        .join(",") +
      "}"
    );
  }
  return JSON.stringify(value);
}

function decode(
  value: unknown,
  length: number,
): Uint8Array<ArrayBuffer> | undefined {
  if (typeof value !== "string" || value === "") return;
  try {
    const bytes = fromBase64Url(value);
    return bytes.length === length ? bytes : undefined;
  } catch {
    return;
  }
}

export type DescriptorVerifier = (
  publicKey: Uint8Array,
  proof: Uint8Array,
  bytes: Uint8Array,
) => Promise<boolean>;
/** The HTTPS origin requested by the caller is part of the signed body. */
export async function readServerDescriptor(
  value: unknown,
  origin: string,
  now = Date.now(),
  fallbackVerifier?: DescriptorVerifier,
): Promise<ServerDescriptor | undefined> {
  if (
    !exact(value, "issuedAt,operator,origin,peers,roles,signature,software,v")
  )
    return;
  const d = value as ServerDescriptor;
  if (
    d.v !== 1 ||
    !httpsOrigin(origin) ||
    d.origin !== origin ||
    !exact(d.software, "protocol,version") ||
    d.software.protocol !== DOOR_PROTOCOL_VERSION ||
    !text(d.software.version, 64) ||
    !exact(d.operator, "contact,key,name") ||
    !text(d.operator.name, 128) ||
    !text(d.operator.contact, 256) ||
    typeof d.operator.key !== "string" ||
    !Array.isArray(d.peers) ||
    d.peers.length > MAX_DIRECTORY_PEERS ||
    !d.peers.every(httpsOrigin) ||
    new Set(d.peers).size !== d.peers.length ||
    d.peers.includes(origin) ||
    !Number.isSafeInteger(d.issuedAt) ||
    d.issuedAt < now - 2 * hour ||
    d.issuedAt > now + 5 * 60_000 ||
    !validRoles(d.roles, origin)
  )
    return;

  if (!d.operator.key.startsWith("ed25519.")) return;
  const key = decode(d.operator.key.slice(8), 32);
  const proof = decode(d.signature, 64);
  if (!key || !proof) return;
  const { signature, ...body } = d;
  try {
    const canonical = canonicalDirectoryJSON(body);
    const bytes = new TextEncoder().encode(canonical);
    let verified: boolean;
    try {
      const publicKey = await crypto.subtle.importKey(
        "raw",
        key,
        "Ed25519",
        false,
        ["verify"],
      );
      verified = await crypto.subtle.verify("Ed25519", publicKey, proof, bytes);
    } catch (cause) {
      if (
        !(cause instanceof DOMException) ||
        cause.name !== "NotSupportedError" ||
        !fallbackVerifier
      )
        return;
      verified = await fallbackVerifier(key, proof, bytes);
    }
    if (verified) return { ...JSON.parse(canonical), signature };
  } catch {
    // An unsupported provider or invalid signature makes this entry unusable.
  }
  return undefined;
}
