import { readServerDescriptor } from "@p2party/protocol";
import { loadDirectory } from "@p2party/net";
import { LOOKUP_DIRECTORY_KEY } from "./browserStorage";
import type { ServerDescriptor } from "@p2party/protocol";
import { operatorName, operatorOrigin } from "./roomOptions";
import { verifyRoomSignatureInWasm } from "./ed25519Seed";
import { roomPilot } from "./environment";
import {
  introductionLookup,
  stunHost,
  type IntroductionLookup,
} from "./introductionLookup";

import type { PrivateOptions } from "./roomOptions";
import { DEFAULT_SIGNALING_URL, DEFAULT_STUN_URLS } from "./defaults";

/** Public role and operator identity. An invitation hint still needs its
 * origin verified before the browser may contact the STUN endpoint. */
export type LookupHint = {
  origin: string;
  name: string;
  key: string;
  url: string;
};
export type RoomLookupPolicy = (
  | { mode: "auto"; hints: LookupHint[] }
  | { mode: "pin"; hint: LookupHint }
  | { mode: "never" }
) & { exclude?: LookupIntroducer[] };
export type LookupIntroducer = { origin: string; key?: string; store?: string };
export type KnownOperator = {
  id: string;
  keys: string[];
  origins: string[];
  hosts: string[];
};
type DirectoryDocument = { origin: string; descriptor: unknown };
const hostedOperator = (): KnownOperator => {
  const hosted = [
    ...roomPilot().stores.map((origin) => new URL(origin).hostname),
    new URL(DEFAULT_SIGNALING_URL).hostname,
    ...DEFAULT_STUN_URLS.flatMap((url) => stunHost(url) ?? []),
  ];
  return {
    id: "p2party",
    keys: [],
    origins: hosted.map((host) => "https://" + host),
    hosts: hosted,
  };
};
export const automaticLookup: RoomLookupPolicy = { mode: "auto", hints: [] };
export function roomIntroducers(
  config: PrivateOptions,
  entries: readonly ServerDescriptor[],
): LookupIntroducer[] | undefined {
  const { service, discovery, recovery } = config;
  if (discovery !== "blind" && recovery !== "blind") return [];
  if (service?.kind === "operators") return service.operators;
  const pilot = roomPilot();
  const defaults = pilot.stores.map((origin) => ({
    origin,
    key: entries.find((d) => d.origin === origin)?.operator.key,
  }));
  if (service?.kind !== "custom") return defaults;
  const operators: LookupIntroducer[] = [];
  for (const store of service.origins) {
    if (pilot.stores.includes(store)) {
      operators.push({ origin: store });
      continue;
    }
    const doc = entries.find((d) => d.roles.introduce?.url === store);
    if (!doc) return;
    operators.push({ origin: doc.origin, key: doc.operator.key, store });
  }
  return recovery === "blind" ? [...operators, ...defaults] : operators;
}
export type SignedRoomLookup = { policy: RoomLookupPolicy; signature: string };
export type RoomLookupSession = {
  policy: RoomLookupPolicy;
  selected?: LookupHint;
  afterIntroduction?: IntroductionLookup;
};
export const lookupConsent = (hint: LookupHint) => [
  hint.origin,
  hint.url,
  "urn:p2party:lookup-operator:" +
    encodeURIComponent(JSON.stringify(lookupFields(hint))),
];
function preferenceFields(policy: RoomLookupPolicy) {
  if (policy.mode === "never") return ["never"];
  if (policy.mode === "pin") return ["pin", lookupFields(policy.hint)];
  return ["auto", ...policy.hints.map(lookupFields)];
}
export function lookupPolicyFields(policy: RoomLookupPolicy) {
  const preference = preferenceFields(policy);
  return policy.exclude?.length
    ? [
        "excluding",
        policy.exclude.map(({ origin, key, store }) => [
          origin,
          key ?? null,
          store ?? null,
        ]),
        preference,
      ]
    : preference;
}
export function readLookupPolicy(fields: unknown): RoomLookupPolicy {
  if (Array.isArray(fields)) {
    if (
      fields[0] === "excluding" &&
      fields.length === 3 &&
      Array.isArray(fields[1]) &&
      fields[1].length > 0 &&
      fields[1].length <= 8 &&
      Array.isArray(fields[2]) &&
      fields[2][0] !== "excluding"
    ) {
      const exclude: LookupIntroducer[] = fields[1].map((row: unknown) => {
        if (!Array.isArray(row) || row.length !== 3)
          throw Error("Invalid introduction operator exclusion.");
        const [origin, key, store] = row;
        if (
          !operatorOrigin(origin) ||
          (key !== null &&
            (typeof key !== "string" ||
              !/^ed25519\.[A-Za-z0-9_-]{43}$/u.test(key))) ||
          (store !== null && !operatorOrigin(store))
        )
          throw Error("Invalid introduction operator exclusion.");
        return { origin, ...(key ? { key } : {}), ...(store ? { store } : {}) };
      });
      return { ...readLookupPolicy(fields[2]), exclude };
    }
    if (fields[0] === "never" && fields.length === 1) return { mode: "never" };
    if (fields[0] === "pin" && fields.length === 2)
      return { mode: "pin", hint: readLookupHint(fields[1]) };
    if (
      fields[0] === "auto" &&
      fields.length <= 9 &&
      JSON.stringify(fields).length <= 4096
    )
      return { mode: "auto", hints: fields.slice(1).map(readLookupHint) };
  }
  throw Error("Invalid lookup policy in the invitation.");
}

export const lookupFields = (hint: LookupHint) => [
  hint.origin,
  hint.name,
  hint.key,
  hint.url,
];
export function readLookupHint(fields: unknown): LookupHint {
  if (!Array.isArray(fields) || fields.length !== 4)
    throw Error("Invalid lookup operator in the invitation.");
  const [origin, name, key, url] = fields;
  if (
    !operatorOrigin(origin) ||
    !operatorName(name) ||
    typeof key !== "string" ||
    !/^ed25519\.[A-Za-z0-9_-]{43}$/u.test(key) ||
    typeof url !== "string" ||
    url.length > 512 ||
    !stunHost(url)
  )
    throw Error("Invalid lookup origin, key or STUN address.");
  return { origin, name, key, url };
}
/** Fetch signed directory entries with the same Ed25519 support as room admission. */
export function loadRoomDirectory(
  origins: readonly string[],
  signal: AbortSignal,
) {
  return loadDirectory(origins, signal, verifyRoomSignatureInWasm);
}
export async function verifyLookupDirectory(
  documents: readonly DirectoryDocument[],
  now = Date.now(),
) {
  if (!documents.length) return [];
  const entries = await Promise.all(
    documents
      .slice(0, 32)
      .map(({ origin, descriptor }) =>
        readServerDescriptor(
          descriptor,
          origin,
          now,
          verifyRoomSignatureInWasm,
        ),
      ),
  );
  return entries.filter(
    (entry): entry is ServerDescriptor => entry !== undefined,
  );
}
function cachedDocuments(): DirectoryDocument[] {
  try {
    const raw = JSON.parse(localStorage.getItem(LOOKUP_DIRECTORY_KEY) ?? "[]");
    if (Array.isArray(raw))
      return raw
        .filter((d) => d && operatorOrigin(d.origin) && d.descriptor)
        .slice(0, 32);
  } catch {
    /* A fresh or storage-blocked browser can still try without lookup. */
  }
  return [];
}
export function cachedLookupDirectory() {
  return verifyLookupDirectory(cachedDocuments());
}
export function cacheCheckedOperators(entries: readonly ServerDescriptor[]) {
  const origins = new Set(entries.map((entry) => entry.origin));
  const records = cachedDocuments().filter(
    (record) => !origins.has(record.origin),
  );
  try {
    localStorage.setItem(
      LOOKUP_DIRECTORY_KEY,
      JSON.stringify(
        [
          ...entries.map((descriptor) => ({
            origin: descriptor.origin,
            descriptor,
          })),
          ...records,
        ].slice(0, 32),
      ),
    );
  } catch {
    /* A blocked browser can use the current check without saving it. */
  }
}
/** Only explicitly checked origins are cached. Signed peer suggestions are
 * never contacted or promoted into verified entries by this operation. */
export async function checkLookupOrigin(origin: string, signal: AbortSignal) {
  if (!operatorOrigin(origin))
    throw Error("Enter an HTTPS origin for the lookup operator.");
  const [descriptor] = await loadRoomDirectory([origin], signal);
  if (!descriptor?.roles.lookup)
    throw Error("The signed directory entry has no current lookup role.");
  cacheCheckedOperators([descriptor]);
  return descriptor;
}

export async function confirmRoomLookup(
  selected: LookupHint,
  signal: AbortSignal,
) {
  const matches = (entry: ServerDescriptor) =>
    entry.origin === selected.origin &&
    entry.operator.key === selected.key &&
    entry.operator.name === selected.name &&
    entry.roles.lookup?.urls.includes(selected.url);
  if ((await cachedLookupDirectory()).some(matches)) return;
  const entry = await checkLookupOrigin(selected.origin, signal);
  if (!matches(entry))
    throw Error("This invitation changed. Ask for a new link.");
}

/** The operator an introduction lookup names: the same name, and the same
 * key when it names one. */
function isIntroductionOperator(
  operator: IntroductionLookup,
  candidate: { name: string; key: string },
) {
  return (
    candidate.name === operator.name &&
    (!operator.key || candidate.key === operator.key)
  );
}

function matchesIntroductionEndpoint(
  operator: IntroductionLookup,
  url: string,
) {
  if (operator.url) return operator.url === url;
  const host = stunHost(url);
  return [operator.origin, operator.store].some(
    (origin) => new URL(origin).hostname === host,
  );
}

export function previewIntroductionLookup(
  config: PrivateOptions,
  policy: RoomLookupPolicy,
) {
  if (!config.lookup || config.discovery !== "blind" || policy.mode === "never")
    return;
  const operator = introductionLookup(config.service);
  if (!operator || policy.mode === "auto") return operator;
  const { hint } = policy;
  if (
    hint.origin === operator.origin &&
    isIntroductionOperator(operator, hint) &&
    matchesIntroductionEndpoint(operator, hint.url)
  )
    return { ...operator, key: hint.key, url: hint.url };
  return undefined;
}

/** A checked directory can contain several services. Match the authority and
 * the particular store used for admission before accepting any lookup address. */
export function introducedLookupUrls(
  preview: IntroductionLookup,
  entry: ServerDescriptor,
) {
  if (
    entry.origin !== preview.origin ||
    entry.roles.introduce?.url !== preview.store
  )
    return [];
  return consentedLookupUrls(preview, [entry]);
}

/**
 * The lookup server the person agreed to use after an introduction
 * (introductionLookupConsent), among signed directory entries: of an entry
 * whose operator is the one agreed to, the URL agreed to, or without one a
 * lookup at that operator's own hosts. At most one. A room gives it the
 * entries of the operators this browser contacted for it
 * (`confirmContactedLookup`).
 */
export function consentedLookupUrls(
  agreed: IntroductionLookup,
  entries: readonly {
    operator: { name: string; key: string };
    roles: { lookup?: { urls: readonly string[] } };
  }[],
): string[] {
  return entries
    .filter((entry) => isIntroductionOperator(agreed, entry.operator))
    .flatMap((entry) => entry.roles.lookup?.urls ?? [])
    .filter((url) => matchesIntroductionEndpoint(agreed, url))
    .slice(0, 1);
}

/** Only called after a successful introduction request, with the actual store
 * origins this browser used. A signature authenticates the role declaration.
 * The pre-disclosed endpoint or the operator's own host limits its destination. */
export async function confirmedIntroductionUrls(
  preview: IntroductionLookup,
  contactedStores: readonly string[],
  signal: AbortSignal,
  verifiedPair?: readonly ServerDescriptor[],
): Promise<string[]> {
  if (!contactedStores.includes(preview.store)) return [];
  if (verifiedPair) {
    const primary = verifiedPair.find(
      (entry) => entry.origin === preview.origin,
    );
    return primary ? introducedLookupUrls(preview, primary) : [];
  }
  const cached = (await cachedLookupDirectory()).find(
    (entry) => entry.origin === preview.origin,
  );
  const known = cached && introducedLookupUrls(preview, cached);
  if (known?.length) return known;
  const [entry] = await loadRoomDirectory([preview.origin], signal);
  if (!entry) return [];
  const urls = introducedLookupUrls(preview, entry);
  if (urls.length) cacheCheckedOperators([entry]);
  return urls;
}

/** Leave space in an invitation for the room authority and contact keys. */
export function shareableLookups(hints: readonly LookupHint[]): LookupHint[] {
  const result: LookupHint[] = [];
  for (const hint of hints) {
    if (result.some((h) => h.origin === hint.origin && h.url === hint.url))
      continue;
    if (result.length === 8) break;
    if (
      JSON.stringify(
        lookupPolicyFields({ mode: "auto", hints: [...result, hint] }),
      ).length <= 3072
    )
      result.push(hint);
  }
  return result;
}
export function roomLookupHints(
  entries: readonly ServerDescriptor[],
): LookupHint[] {
  return entries.flatMap(({ origin, operator, roles }) =>
    (roles.lookup?.urls ?? []).map((url) => ({
      origin,
      name: operator.name,
      key: operator.key,
      url,
    })),
  );
}
function randomIndex(length: number) {
  const value = new Uint32Array(1);
  const limit = 2 ** 32 - (2 ** 32 % length);
  do crypto.getRandomValues(value);
  while (value[0] >= limit);
  return value[0] % length;
}
/** Unknown ownership of a historical custom introduction fails closed.
 * The directory authenticates keys and roles, not administrative independence. */
export function selectRoomLookup(
  policy: RoomLookupPolicy,
  cached: readonly LookupHint[],
  introductions: readonly LookupIntroducer[] | undefined,
  known: readonly KnownOperator[] = [hostedOperator()],
  draw = randomIndex,
  approved: (hint: LookupHint) => boolean = () => true,
): LookupHint | undefined {
  if (policy.mode === "never" || !introductions) return;
  const keys = new Set(introductions.flatMap((i) => (i.key ? [i.key] : [])));
  const hosts = new Set(
    introductions
      .flatMap((i) => [i.origin, ...(i.store ? [i.store] : [])])
      .map((s) => new URL(s).hostname),
  );
  const candidates =
    policy.mode === "pin" ? [policy.hint] : [...cached, ...policy.hints];
  let previousSize: number;
  do {
    previousSize = keys.size + hosts.size;
    for (const owner of known)
      if (
        owner.keys.some((k) => keys.has(k)) ||
        owner.hosts.some((h) => hosts.has(h)) ||
        owner.origins.some((o) => hosts.has(new URL(o).hostname))
      ) {
        for (const key of owner.keys) keys.add(key);
        for (const host of owner.hosts) hosts.add(host);
        for (const origin of owner.origins) hosts.add(new URL(origin).hostname);
      }
    for (const hint of cached) {
      const originHost = new URL(hint.origin).hostname;
      if (keys.has(hint.key) || hosts.has(originHost)) {
        keys.add(hint.key);
        hosts.add(originHost);
        const host = stunHost(hint.url);
        if (host) hosts.add(host);
      }
    }
  } while (keys.size + hosts.size !== previousSize);
  const operators = new Map<string, Map<string, LookupHint>>();
  for (const hint of candidates) {
    const host = stunHost(hint.url);
    if (
      !host ||
      hosts.has(host) ||
      keys.has(hint.key) ||
      hosts.has(new URL(hint.origin).hostname) ||
      !approved(hint)
    )
      continue;
    const owner =
      known.find(
        (o) => o.keys.includes(hint.key) || o.origins.includes(hint.origin),
      )?.id ?? hint.key;
    const urls = operators.get(owner) ?? new Map<string, LookupHint>();
    if (!urls.has(hint.url)) urls.set(hint.url, hint);
    operators.set(owner, urls);
  }
  if (!operators.size) return;
  const urls = [...operators.values()][draw(operators.size)];
  return [...urls.values()][draw(urls.size)];
}
