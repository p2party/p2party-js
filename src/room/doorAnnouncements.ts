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

const PASS_MS = 60_000;
const SKEW_MS = 5 * 60_000;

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
    f.at > now + SKEW_MS ||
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
    f.at > now + SKEW_MS ||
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

/** The hosts of the operators that announced holders use, from the signed
 * directory: what a member that never contacted them keeps out of ICE. */
export function doorOperatorHosts(
  origins: Iterable<string>,
  instances: readonly DoorInstance[],
): Set<string> {
  const hosts = new Set<string>();
  const byOrigin = new Map(instances.map((i) => [i.origin, i]));
  for (const origin of origins) {
    const entry = byOrigin.get(origin);
    if (entry) for (const host of operatorHosts(entry)) hosts.add(host);
  }
  return hosts;
}

/**
 * R1: the operators a member keeps out of its ICE servers.
 *
 * An operator that served as this room's door in any epoch this member has
 * seen knows the door existed, its holder and its arrivals; a member that
 * did not enter through it, or hold the door there, never sends it STUN or
 * TURN afterwards, whether the door is now off or held elsewhere. The set
 * lives as long as the room session and travels in the room's checkpoint.
 * Origins come from verified door-held announcements of eligible holders;
 * their hosts from the signed directory.
 */
export class DoorOperators {
  private readonly served: Set<string>;
  private readonly contacted: Set<string>;
  constructor(saved?: {
    served?: readonly string[];
    contacted?: readonly string[];
  }) {
    this.served = new Set(saved?.served ?? []);
    this.contacted = new Set(saved?.contacted ?? []);
  }
  /** An eligible holder announced the door at this origin. */
  servedAt(origin: string) {
    if (!origin || this.served.has(origin)) return false;
    this.served.add(origin);
    return true;
  }
  /** This browser entered through, or held the door at, this origin. */
  contactedAt(origin: string) {
    if (!origin || this.contacted.has(origin)) return false;
    this.contacted.add(origin);
    return true;
  }
  /** Origins whose operator this member must not contact. */
  excluded(): Set<string> {
    return new Set([...this.served].filter((o) => !this.contacted.has(o)));
  }
  checkpoint() {
    return { served: [...this.served], contacted: [...this.contacted] };
  }
  /**
   * The lookup servers a link may use. Until the signed directory is loaded
   * and lists every excluded origin, no lookup server can be shown not to be
   * an excluded operator's, so none is used: the link tries without STUN.
   * Fail closed, never open.
   */
  lookup(
    lookupUrls: readonly string[],
    directory: readonly DoorInstance[] | undefined,
  ): string[] {
    const excluded = this.excluded();
    if (!excluded.size) return [...lookupUrls];
    if (!directory) return [];
    // Origins come only from the signed directory; one it no longer lists
    // has no hosts to filter and never turns lookups off for the room.
    const blocked = doorOperatorHosts(excluded, directory);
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
    if (this.closed || this.entries || this.loading) return;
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
  }
  close() {
    this.closed = true;
    clearTimeout(this.timer);
  }
}
