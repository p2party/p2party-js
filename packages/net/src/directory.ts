import { readBoundedBody } from "./boundedBody";
import { Sha512Stream } from "@p2party/crypto";
import {
  MAX_DIRECTORY_PEERS,
  httpsOrigin,
  readServerDescriptor,
  type DirectoryRoles,
  type DescriptorVerifier,
  type ServerDescriptor,
} from "@p2party/protocol";

const maxDescriptorBytes = 16_384;
const descriptorPath = "/.well-known/p2party-server.json";

async function fetchEntry(
  origin: string,
  signal: AbortSignal,
  fallbackVerifier?: DescriptorVerifier,
) {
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
  const bytes = await readBoundedBody(response, maxDescriptorBytes);
  const data: unknown = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
  );
  return readServerDescriptor(data, origin, undefined, fallbackVerifier);
}

/** Resolve precisely the supplied origins. Signed peer suggestions are returned as
 * data. A browser can show them for selection without contacting them on join. */
export async function loadDirectory(
  origins: readonly string[],
  signal?: AbortSignal,
  fallbackVerifier?: DescriptorVerifier,
): Promise<ServerDescriptor[]> {
  if (origins.length > MAX_DIRECTORY_PEERS || !origins.every(httpsOrigin))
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
            fallbackVerifier,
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
    distinctOperators > MAX_DIRECTORY_PEERS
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
