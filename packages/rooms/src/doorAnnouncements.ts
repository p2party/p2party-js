/**
 * What door holders tell the room, and what members believe of it.
 *
 * - `door-held`: a holder says it holds the door at the signaling instance
 *   `origin`, at time `at`. Members accept it only from an eligible holder of
 *   the current door epoch, with that holder's certified signature over the
 *   anchor, the epoch, the origin and the time.
 * - `door-pass`: a holder asks one eligible member to take the door over.
 *   The recipient checks the holder's signature over the anchor, both
 *   members, the epoch and the time, whoever delivered it; the coordinator
 *   relays it only from an eligible holder. A pass older than a minute, or
 *   one already seen, does nothing.
 *
 * Hosts a member keeps out of its ICE servers (R1) come from the signed
 * directory entry of the announced origin, never from the announcement.
 */
import {
  rollingBytes,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import { doorHolders, type RollingView } from "./rollingGroupMembership";
import type { DynamicFrame } from "./dynamicGroupWire";
import type { DoorInstance } from "./doorAdmission";
import { iceUrlHost, operatorHosts, type DoorHeld } from "./doorKeeper";
import { DOOR_SKEW_MS } from "./doorFreshness";

const PASS_MS = 60_000;

const heldBytes = (anchor: string, held: DoorHeld) =>
  rollingBytes("door-held", [
    anchor,
    held.holder,
    held.epoch,
    held.origin,
    held.at,
  ]);
const passBytes = (
  anchor: string,
  holder: string,
  to: string,
  epoch: number,
  at: number,
) => rollingBytes("door-pass", [anchor, holder, to, epoch, at]);

/** This holder's signed announcement; an empty origin: it stopped. */
export async function signDoorHeld(
  view: RollingView,
  signer: RollingSigner,
  origin: string,
  at = Date.now(),
): Promise<DynamicFrame> {
  const held: DoorHeld = {
    holder: signer.identity,
    epoch: view.door?.epoch ?? 0,
    origin,
    at,
  };
  return {
    kind: "door-held",
    ...held,
    signature: await signer.sign(heldBytes(view.anchor, held)),
  };
}
/** A member's check of a `door-held`: an eligible holder of this epoch,
 * signed, not from the future, at an origin of the signed directory (or
 * empty: the holder stopped). An origin the directory does not list is
 * ignored: no announcement can name a host to keep out of ICE, or turn
 * lookups off for the room. */
export async function readDoorHeld(
  view: RollingView,
  f: DynamicFrame,
  origins: ReadonlySet<string>,
  now = Date.now(),
): Promise<DoorHeld | undefined> {
  if (
    view.door?.state !== "on" ||
    typeof f.holder !== "string" ||
    !doorHolders(view).includes(f.holder) ||
    f.epoch !== view.door.epoch ||
    typeof f.origin !== "string" ||
    (f.origin !== "" && !origins.has(f.origin)) ||
    typeof f.at !== "number" ||
    !Number.isSafeInteger(f.at) ||
    f.at > now + DOOR_SKEW_MS ||
    typeof f.signature !== "string"
  )
    return;
  const held: DoorHeld = {
    holder: f.holder,
    epoch: f.epoch,
    origin: f.origin,
    at: Math.min(f.at, now),
  };
  try {
    await verifyRollingSignature(
      held.holder,
      heldBytes(view.anchor, { ...held, at: f.at }),
      f.signature,
    );
  } catch {
    return;
  }
  return held;
}

/** A holder's signed request that `to` takes the door over. */
export async function signDoorPass(
  view: RollingView,
  signer: RollingSigner,
  to: string,
  at = Date.now(),
): Promise<DynamicFrame> {
  const epoch = view.door?.epoch ?? 0;
  return {
    kind: "door-pass",
    holder: signer.identity,
    to,
    epoch,
    at,
    signature: await signer.sign(
      passBytes(view.anchor, signer.identity, to, epoch, at),
    ),
  };
}
/**
 * A check of a `door-pass`, by its recipient or by the coordinator that
 * relays it. `seen` keeps the signatures already used, so a replay does
 * nothing.
 */
export async function readDoorPass(
  view: RollingView,
  f: DynamicFrame,
  seen: Set<string>,
  now = Date.now(),
): Promise<{ holder: string; to: string; epoch: number } | undefined> {
  const holders = doorHolders(view);
  if (
    view.door?.state !== "on" ||
    typeof f.holder !== "string" ||
    typeof f.to !== "string" ||
    f.holder === f.to ||
    !holders.includes(f.holder) ||
    !holders.includes(f.to) ||
    f.epoch !== view.door.epoch ||
    typeof f.at !== "number" ||
    !Number.isSafeInteger(f.at) ||
    f.at > now + DOOR_SKEW_MS ||
    f.at < now - PASS_MS ||
    typeof f.signature !== "string" ||
    seen.has(f.signature)
  )
    return;
  try {
    await verifyRollingSignature(
      f.holder,
      passBytes(view.anchor, f.holder, f.to, f.epoch, f.at),
      f.signature,
    );
  } catch {
    return;
  }
  seen.add(f.signature);
  if (seen.size > 256) seen.delete(seen.values().next().value!);
  return { holder: f.holder, to: f.to, epoch: f.epoch };
}

/** What a member keeps of R1 across reloads. */
export type DoorOperatorsCheckpoint = {
  /** Directory-verified origins that served the door, with their hosts as
   * the signed directory named them when they were verified. */
  served: [string, string[]][];
  /** How many entries `served` has: a shorter list was cut short. */
  count: number;
  /** Origins named before the directory could verify them. */
  pending: string[];
  /** Origins this browser contacted for this room. */
  contacted: string[];
};

const isOrigin = (value: unknown): value is string => {
  if (typeof value !== "string" || value.length > 512 || !URL.canParse(value))
    return false;
  const url = new URL(value);
  return url.protocol === "https:" && url.origin === value;
};
const isHosts = (value: unknown): value is string[] =>
  Array.isArray(value) &&
  value.length > 0 &&
  value.every((h) => typeof h === "string" && h.length > 0 && h.length <= 255);

/**
 * R1: the operators a member keeps out of its ICE servers.
 *
 * An operator that served as this room's door in any epoch this member has
 * seen knows the door existed, its holder and its arrivals; a member that
 * did not enter through it, or hold the door there, never sends it STUN or
 * TURN afterwards, whether the door is now off or held elsewhere.
 *
 * - Only an origin the signed directory lists enters the set, and its hosts
 *   are taken from the directory once, when it is verified, and kept: an
 *   operator that leaves the directory later stays filtered.
 * - An origin named before the directory is here (in an invitation, an
 *   announcement or a checkpoint) waits as pending, and no lookup server is
 *   used meanwhile: fail closed, never open. The directory then admits it or
 *   drops it; an unlisted one changes nothing.
 * - A saved set is read strictly. An entry that is not exactly an HTTPS
 *   origin with its hosts, or a list shorter than its count, makes the set
 *   incomplete: no lookup server until the directory is here, and then every
 *   signal operator it lists counts as one that served the door.
 * - The set lives as long as the room session and travels in the room's
 *   checkpoint.
 */
/**
 * `door-held` frames kept until they can be checked: before the signed
 * directory is here, or while this browser's own seat is on its way. Only
 * from the holder itself or the coordinator, only for a holder the
 * certified view names, one per holder and a few in all (the oldest goes).
 */
export class PendingHeld<Edge> {
  private readonly frames = new Map<
    string,
    { edge: Edge; from: string; f: DynamicFrame }
  >();
  constructor(private readonly limit = 8) {}
  keep(view: RollingView, edge: Edge, from: string, f: DynamicFrame) {
    const holder = f.holder;
    if (
      typeof holder !== "string" ||
      (from !== holder && from !== view.host) ||
      !doorHolders(view).includes(holder)
    )
      return false;
    this.frames.delete(holder);
    this.frames.set(holder, { edge, from, f });
    for (const oldest of this.frames.keys()) {
      if (this.frames.size <= this.limit) break;
      this.frames.delete(oldest);
    }
    return true;
  }
  /** Every kept frame, once: the store is empty after. */
  take() {
    const all = [...this.frames.values()];
    this.frames.clear();
    return all;
  }
  clear() {
    this.frames.clear();
  }
  get size() {
    return this.frames.size;
  }
}

export class DoorOperators {
  private readonly served = new Map<string, readonly string[]>();
  private readonly pending = new Set<string>();
  private readonly contacted = new Set<string>();
  /** A saved set lost entries: every signal operator is kept out. */
  private incomplete = false;
  constructor(saved?: unknown) {
    if (saved === undefined) return;
    const s = saved as Partial<Record<keyof DoorOperatorsCheckpoint, unknown>>;
    const served = Array.isArray(s?.served) ? s.served : undefined;
    if (!served || s.count !== served.length) this.incomplete = true;
    for (const entry of served ?? []) {
      if (isOrigin(entry)) this.pending.add(entry);
      else if (
        Array.isArray(entry) &&
        entry.length === 2 &&
        isOrigin(entry[0]) &&
        isHosts(entry[1])
      )
        this.served.set(entry[0], [...entry[1]]);
      else this.incomplete = true;
    }
    for (const origin of Array.isArray(s?.pending) ? s.pending : [])
      if (isOrigin(origin)) this.pending.add(origin);
      else this.incomplete = true;
    for (const origin of Array.isArray(s?.contacted) ? s.contacted : [])
      if (isOrigin(origin)) this.contacted.add(origin);
  }
  /**
   * An origin named as the door's: verified against the signed directory,
   * or pending until it is. Verified, every origin of that operator's key
   * served it: an operator may list its stores, signaling and lookup
   * servers at separate origins. True when the set changed.
   */
  servedAt(origin: string, directory?: readonly DoorInstance[]) {
    if (!origin) return false;
    if (!directory) {
      if (this.served.has(origin) || this.pending.has(origin)) return false;
      this.pending.add(origin);
      return true;
    }
    this.pending.delete(origin);
    const key = directory.find((i) => i.origin === origin)?.operator.key;
    if (key === undefined) return false;
    let changed = false;
    for (const entry of directory)
      if (entry.operator.key === key && !this.served.has(entry.origin)) {
        this.served.set(entry.origin, operatorHosts(entry));
        changed = true;
      }
    return changed;
  }
  /** Settle every pending origin against the signed directory, and after
   * a damaged restore, count every signal operator it lists. */
  verify(directory: readonly DoorInstance[]) {
    for (const origin of [...this.pending]) this.servedAt(origin, directory);
    for (const origin of [...this.contacted])
      this.contactedAt(origin, directory);
    if (!this.incomplete) return;
    for (const entry of directory)
      if (entry.roles.signal && !this.served.has(entry.origin))
        this.served.set(entry.origin, operatorHosts(entry));
    this.incomplete = false;
  }
  /**
   * This browser reached the operator at this origin for this room: it
   * entered through it (its stores or its door), or held the door there.
   * With the signed directory, every origin of that operator's key counts:
   * the operator already saw this browser. True when the set changed.
   */
  contactedAt(origin: string, directory?: readonly DoorInstance[]) {
    if (!origin) return false;
    const before = this.contacted.size;
    this.contacted.add(origin);
    const key = directory?.find((i) => i.origin === origin)?.operator.key;
    if (key !== undefined)
      for (const instance of directory!)
        if (instance.operator.key === key) this.contacted.add(instance.origin);
    return this.contacted.size !== before;
  }
  /** The signed directory's entries of the operators this browser
   * contacted for this room: every entry under the key of an origin it
   * contacted. Undefined while the directory is needed and not here. */
  contactedEntries(directory?: readonly DoorInstance[]) {
    if (!this.contacted.size) return [];
    if (!directory) return undefined;
    const keys = new Set(
      directory
        .filter((entry) => this.contacted.has(entry.origin))
        .map((entry) => entry.operator.key),
    );
    return directory.filter((entry) => keys.has(entry.operator.key));
  }
  /** Verified origins whose operator this member must not contact. */
  excluded(): Set<string> {
    return new Set(
      [...this.served.keys()].filter((o) => !this.contacted.has(o)),
    );
  }
  /** Some origin still waits for the directory. */
  get unverified() {
    return this.pending.size > 0 || this.incomplete;
  }
  /** Verified origins, for the next newcomer's invitation. */
  origins(): string[] {
    return [...this.served.keys()];
  }
  checkpoint(): DoorOperatorsCheckpoint {
    return {
      served: [...this.served].map(([origin, hosts]) => [origin, [...hosts]]),
      count: this.served.size,
      pending: [...this.pending],
      contacted: [...this.contacted],
    };
  }
  /**
   * The lookup servers a link may use: none while an origin waits for the
   * directory, otherwise every one whose host no excluded operator named.
   */
  lookup(lookupUrls: readonly string[]): string[] {
    if (this.unverified) return [];
    const blocked = new Set<string>();
    for (const origin of this.excluded())
      for (const host of this.served.get(origin) ?? []) blocked.add(host);
    if (!blocked.size) return [...lookupUrls];
    return lookupUrls.filter((url) => {
      const host = iceUrlHost(url);
      return !!host && !blocked.has(host);
    });
  }
}

/**
 * The door's directory, loaded as soon as the door is on and retried with
 * backoff: an empty or failed load is never kept as a result.
 */
export class DoorDirectory {
  private entries?: readonly DoorInstance[];
  private loading?: Promise<void>;
  private failures = 0;
  private nextAt = 0;
  private timer?: ReturnType<typeof setTimeout>;
  private closed = false;
  constructor(
    private readonly load: () => Promise<readonly DoorInstance[]>,
    private readonly loaded: () => void,
    private readonly now: () => number = Date.now,
  ) {}
  /** The verified entries, or undefined until a load succeeded. */
  get value() {
    return this.entries;
  }
  /** Load now unless loaded, loading or backing off. */
  ensure() {
    if (this.closed || this.entries || this.loading) return this.loading;
    const wait = this.nextAt - this.now();
    if (wait > 0) {
      this.timer ??= setTimeout(() => {
        this.timer = undefined;
        this.ensure();
      }, wait);
      return;
    }
    this.loading = this.load()
      .then((entries) => {
        if (!entries.length) throw Error("The directory is empty.");
        this.entries = entries;
        this.failures = 0;
        this.loaded();
      })
      .catch(() => {
        this.failures++;
        this.nextAt =
          this.now() + Math.min(60_000, 1000 * 2 ** (this.failures - 1));
      })
      .finally(() => {
        this.loading = undefined;
        if (!this.entries) this.ensure();
      });
    return this.loading;
  }
  close() {
    this.closed = true;
    clearTimeout(this.timer);
  }
}
