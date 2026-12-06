import { boundedWindowBytes } from "./blindRendezvous/prototype/windowRead";
import { Sha512Stream } from "./db/sha512Stream";
import { DOOR_PROTOCOL_VERSION, RELAY_GRANT_PATH } from "./utils/constants";
import { canonicalIp } from "./utils/iceObservation";

const hour = 3600000;
const maxDirectoryPeers = 32;
const maxDescriptorBytes = 16_384;
const descriptorPath = "/.well-known/p2party-server.json";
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
  if (
    typeof value !== "string" ||
    value.length !== Math.ceil((length * 4) / 3) ||
    !/^[A-Za-z0-9_-]+$/u.test(value)
  )
    return;
  const raw = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
  if (
    raw.length !== length ||
    btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "") !==
      value
  )
    return;
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

/** The HTTPS origin requested by the caller is part of the signed body. */
export async function readServerDescriptor(
  value: unknown,
  origin: string,
  now = Date.now(),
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
    d.peers.length > maxDirectoryPeers ||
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
    const publicKey = await crypto.subtle.importKey(
      "raw",
      key,
      "Ed25519",
      false,
      ["verify"],
    );
    if (await crypto.subtle.verify("Ed25519", publicKey, proof, bytes))
      return { ...JSON.parse(canonical), signature };
  } catch {
    // An unsupported provider or invalid signature makes this entry unusable.
  }
  return undefined;
}

async function fetchEntry(origin: string, signal: AbortSignal) {
  const response = await fetch(origin + descriptorPath, {
    signal,
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-store",
  });
  if (
    !response.ok ||
    response.redirected ||
    Number(response.headers.get("content-length")) > maxDescriptorBytes
  ) {
    await response.body?.cancel();
    return;
  }
  const bytes = await boundedWindowBytes(response, maxDescriptorBytes);
  const data: unknown = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
  );
  return readServerDescriptor(data, origin);
}

/** Resolve precisely the supplied origins. Signed peer suggestions are returned as
 * data. A browser can show them for selection without contacting them on join. */
export async function loadDirectory(
  origins: readonly string[],
  signal?: AbortSignal,
): Promise<ServerDescriptor[]> {
  if (origins.length > maxDirectoryPeers || !origins.every(httpsOrigin))
    throw Error("Invalid directory origins");
  signal?.throwIfAborted();
  const unique = [...new Set(origins)];
  const entries: ServerDescriptor[] = [];
  for (let i = 0; i < unique.length; i += 4) {
    const results = await Promise.all(
      unique.slice(i, i + 4).map(async (origin) => {
        const timeout = AbortSignal.timeout(6000);
        try {
          return await fetchEntry(
            origin,
            signal ? AbortSignal.any([signal, timeout]) : timeout,
          );
        } catch {
          signal?.throwIfAborted();
          return undefined;
        }
      }),
    );
    signal?.throwIfAborted();
    for (const entry of results) if (entry) entries.push(entry);
  }
  return entries;
}

/** Choose distinct origins, preferring different operator keys when possible. */
export function pick(
  directory: readonly ServerDescriptor[],
  role: keyof DirectoryRoles,
  {
    distinctOperators = role === "introduce" ? 2 : 1,
    prefer = [],
  }: { distinctOperators?: number; prefer?: readonly string[] } = {},
) {
  if (
    !Number.isSafeInteger(distinctOperators) ||
    distinctOperators < 1 ||
    distinctOperators > maxDirectoryPeers
  )
    throw Error("Invalid number of directory operators");
  const byOrigin = new Map<string, ServerDescriptor>();
  for (const entry of directory) {
    if (entry.roles[role] && !byOrigin.has(entry.origin))
      byOrigin.set(entry.origin, entry);
  }
  const ordered = [...new Set([...prefer, ...byOrigin.keys()])].flatMap(
    (origin) => {
      const entry = byOrigin.get(origin);
      return entry ? [entry] : [];
    },
  );
  const keys = new Set<string>();
  const servers: ServerDescriptor[] = [];
  for (const entry of ordered) {
    if (keys.has(entry.operator.key)) continue;
    keys.add(entry.operator.key);
    servers.push(entry);
    if (servers.length === distinctOperators) break;
  }
  if (servers.length < distinctOperators) {
    for (const entry of ordered) {
      if (!servers.includes(entry)) servers.push(entry);
      if (servers.length === distinctOperators) break;
    }
  }
  return { servers, sameOperator: keys.size === 1 };
}

const pickForRoomDomain = new TextEncoder().encode(
  "p2party/pick-for-room/v1\0",
);
const utf8 = new TextEncoder();

/**
 * The rendezvous score of one signaling instance for one room:
 * SHA-512("p2party/pick-for-room/v1\0" ‖ locator ‖ utf8(origin) ‖ "\0" ‖
 * utf8(operator.key)), read as an unsigned big-endian number.
 */
export function roomInstanceScore(
  locator: Uint8Array,
  origin: string,
  operatorKey: string,
): Uint8Array {
  return new Sha512Stream()
    .update(pickForRoomDomain)
    .update(locator)
    .update(utf8.encode(origin))
    .update(Uint8Array.of(0))
    .update(utf8.encode(operatorKey))
    .digest();
}

function compareScores(a: Uint8Array, b: Uint8Array) {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/**
 * Rank the signal-role instances of a signed directory for one room, best
 * first (rendezvous hashing). Every member and arrival that knows the room's
 * locator reaches the same instance with no traffic between instances. When
 * an instance is removed, only the rooms that ranked it first move, to their
 * next-ranked instance.
 *
 * Only descriptors with `roles.signal` take part, once per origin (the first
 * entry wins), and origins in `down` are skipped. The highest score ranks
 * first, as the server's reference (p2party-server tests/door/pickForRoom.ts)
 * does. Pass verified descriptors only (`loadDirectory` returns those).
 */
export function pickForRoom<
  T extends {
    origin: string;
    operator: { key: string };
    roles: { signal?: unknown };
  },
>(
  directory: readonly T[],
  role: "signal",
  locator: Uint8Array,
  down: ReadonlySet<string> = new Set(),
): T[] {
  if (role !== "signal") throw Error("pickForRoom ranks signal instances");
  if (!(locator instanceof Uint8Array) || locator.length !== 64)
    throw Error("A room locator is 64 bytes");
  const seen = new Set<string>();
  const scored: { entry: T; score: Uint8Array }[] = [];
  for (const entry of directory) {
    if (!entry.roles[role] || seen.has(entry.origin)) continue;
    seen.add(entry.origin);
    if (down.has(entry.origin)) continue;
    scored.push({
      entry,
      score: roomInstanceScore(locator, entry.origin, entry.operator.key),
    });
  }
  return scored
    .sort((a, b) => compareScores(b.score, a.score))
    .map(({ entry }) => entry);
}
