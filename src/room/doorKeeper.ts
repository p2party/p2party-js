/**
 * Holding a room's words-and-PIN door (spec sections 4.2 and 5).
 *
 * Eligible holders are the member that turned the door on and the PIN
 * entrants of this door epoch that consented to hold it; each signed for it
 * (rollingGroupMembership.ts). Among those online, the one with the lowest
 * SHA-512(anchor ‖ "\0" ‖ door epoch ‖ "\0" ‖ identity) holds the door: it
 * logs in at the instance pickForRoom ranks first for the locator, opens the
 * door with the door key, answers knocks, and tells the room it holds the
 * door with a signed `door-held`.
 *
 * - Graceful: a holder that is no longer first, or that leaves, sends
 *   `door-pass` to the first; that member opens with `replace`, and the old
 *   holder gets `doorReplaced` and closes its socket.
 * - Socket lost: the server keeps the door's key for 120 s; the next
 *   member, once it observes the holder's link loss, reopens with the same
 *   key, which only the certified key can do in that grace.
 * - Partition: a holder still on the server but lost to the room is swapped
 *   with `replace` only once its pause is certified.
 * - Squatting: a door held under another key belongs to someone outside the
 *   room; the room turns its door on again with new words.
 * - Instance death: the holder marks the instance down for ten minutes and
 *   opens at the next rank.
 */
import type { OneRoomDoorKeys } from "../session";
import type { GroupEnvelopeModule } from "./groupEnvelopeApi";
import {
  doorHolders,
  type DoorRecord,
  type RollingView,
} from "./rollingGroupMembership";
import {
  DoorSignaling,
  type DoorKnock,
  type DoorSigningKey,
} from "./doorSignaling";
import { DoorRefusals } from "./doorSession";
import {
  serveKnock,
  type DoorInstance,
  type DoorRequest,
  type IntroductionCarrier,
} from "./doorAdmission";
import { hex, unhex } from "./volunteerChannels";

/** What a member that may hold the door knows of it. */
export type DoorSecrets = {
  epoch: number;
  name: string;
  words: string;
  keys: OneRoomDoorKeys;
  /** The door key; only eligible holders have it. */
  doorKey?: DoorSigningKey;
  /** Its seed, as the checkpoint keeps it. */
  seed?: string;
};
/** A holder's signed announcement, as members keep it (doorAnnouncements.ts
 * checks it). An empty origin: the holder stopped. */
export type DoorHeld = {
  holder: string;
  epoch: number;
  origin: string;
  at: number;
};
export type DoorNotice = "squatted" | "rotated" | "absent";

export type DoorKeeperHost = {
  self: string;
  sdk: typeof import("../session");
  module: GroupEnvelopeModule;
  wasmBinary?: ArrayBuffer | Uint8Array;
  view(): RollingView | undefined;
  /** A member this browser can reach now, directly or through the coordinator. */
  reachable(id: string): boolean;
  secrets(): DoorSecrets | undefined;
  instances(): Promise<readonly DoorInstance[]>;
  connect?(url: string, origin: string): Promise<DoorSignaling>;
  admit(
    request: DoorRequest,
    carrier: IntroductionCarrier,
    knockId: string,
    signal: AbortSignal,
  ): Promise<void>;
  /** Tell the room this browser holds the door (null: it stopped). */
  announce(held: { epoch: number; origin: string } | null): void;
  /** Ask the first-ranked member to take the door over. */
  pass(to: string, epoch: number): void;
  /** This browser contacted the door's operator for this room (R1). */
  contacted(origin: string, hosts: string[]): void;
  notice(notice: DoorNotice): void;
  changed(): void;
};

const DOWN_MS = 10 * 60_000;
const utf8 = new TextEncoder();

/** The holder ranking of one member at one door epoch. */
export async function doorRank(
  anchor: string,
  epoch: number,
  identity: string,
): Promise<string> {
  return hex(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-512",
        utf8.encode(`${anchor}\0${String(epoch)}\0${identity}`),
      ),
    ),
  );
}

/** Hosts an operator's descriptor names: signaling, lookup and relay. */
export function operatorHosts(instance: DoorInstance): string[] {
  const hosts = new Set<string>();
  const add = (url: string) => {
    const match = /^(?:stuns?|turns?):\[?([^\]:?/]+)/iu.exec(url);
    if (match) hosts.add(match[1].toLowerCase());
    else if (URL.canParse(url)) hosts.add(new URL(url).hostname.toLowerCase());
  };
  add(instance.origin);
  if (instance.roles.signal) add(instance.roles.signal.url);
  for (const url of instance.roles.lookup?.urls ?? []) add(url);
  for (const url of instance.roles.relay?.urls ?? []) add(url);
  return [...hosts];
}

type Holding = {
  epoch: number;
  socket: DoorSignaling;
  origin: string;
  hosts: string[];
};

export class DoorKeeper {
  private holding?: Holding;
  private opening?: Promise<void>;
  private readonly down = new Map<string, number>();
  private readonly ranks = new Map<string, string>();
  private readonly refusals = new DoorRefusals();
  private readonly heard = new Map<string, DoorHeld>();
  private timer?: ReturnType<typeof setTimeout>;
  private retryAt = 0;
  private lastAttempt = 0;
  /** The door epoch a squatter holds: stand aside until the words change. */
  private squatted?: number;
  private replaceNext = false;
  private passedTo?: string;
  private closed = false;
  constructor(private readonly host: DoorKeeperHost) {}

  /** The door this browser holds now, if any. */
  get held(): { origin: string; epoch: number } | undefined {
    return (
      this.holding && {
        origin: this.holding.origin,
        epoch: this.holding.epoch,
      }
    );
  }
  /** The latest holder announced for the current epoch. */
  holder(): DoorHeld | undefined {
    const epoch = this.host.view()?.door?.epoch;
    let latest: DoorHeld | undefined;
    for (const held of this.heard.values())
      if (held.epoch === epoch && (!latest || held.at > latest.at))
        latest = held;
    return latest;
  }
  /** Origins where eligible holders of this epoch hold the door (R1). */
  holderOrigins(): Set<string> {
    this.prune();
    const origins = new Set<string>();
    for (const held of this.heard.values())
      if (held.origin) origins.add(held.origin);
    if (this.holding) origins.add(this.holding.origin);
    return origins;
  }
  /** Forget announcements of earlier epochs and of members no longer
   * eligible. */
  prune() {
    const view = this.host.view();
    const holders = new Set(view ? doorHolders(view) : []);
    for (const [id, held] of this.heard)
      if (held.epoch !== view?.door?.epoch || !holders.has(id))
        this.heard.delete(id);
  }
  /** A verified `door-held` from an eligible holder of this epoch. */
  heardHolder(held: DoorHeld) {
    const known = this.heard.get(held.holder);
    if (known && known.epoch === held.epoch && known.at >= held.at) return;
    this.heard.set(held.holder, held);
    this.prune();
    this.schedule(50);
  }
  /** A holder asked this browser to take the door over. */
  takeOver(epoch: number) {
    if (this.host.view()?.door?.epoch !== epoch) return;
    this.replaceNext = true;
    this.schedule(0);
  }

  /** Re-run the decision soon; cheap to call on every change. */
  schedule(delay = 100) {
    if (this.closed) return;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.evaluate().catch(() => {});
    }, delay);
  }

  private async rank(anchor: string, epoch: number, id: string) {
    const key = `${String(epoch)}/${id}`;
    let value = this.ranks.get(key);
    if (!value) {
      value = await doorRank(anchor, epoch, id);
      this.ranks.set(key, value);
    }
    return value;
  }

  /** The online eligible members, best first. */
  private async ranked(view: RollingView, door: DoorRecord) {
    const paused = new Set((view.paused ?? []).map((m) => m.identity));
    const online = doorHolders(view).filter(
      (id) =>
        !paused.has(id) && (id === this.host.self || this.host.reachable(id)),
    );
    const scored = await Promise.all(
      online.map(async (id) => ({
        id,
        rank: await this.rank(view.anchor, door.epoch, id),
      })),
    );
    return scored.sort((a, b) => (a.rank < b.rank ? -1 : 1)).map((s) => s.id);
  }

  async evaluate() {
    if (this.closed) return;
    const view = this.host.view();
    const door = view?.door;
    const secrets = this.host.secrets();
    if (
      !view ||
      door?.state !== "on" ||
      !secrets?.doorKey ||
      secrets.epoch !== door.epoch ||
      !doorHolders(view).includes(this.host.self)
    ) {
      await this.release(true);
      return;
    }
    if (this.holding && this.holding.epoch !== door.epoch)
      await this.release(true);
    const ranked = await this.ranked(view, door);
    const first = ranked[0];
    if (first !== this.host.self) {
      // Another eligible member ranks first: hand the door to it once.
      if (this.holding && first && this.passedTo !== first) {
        this.passedTo = first;
        this.host.pass(first, door.epoch);
      }
      return;
    }
    this.passedTo = undefined;
    if (this.holding?.socket.isOpen || this.opening) return;
    if (this.squatted === door.epoch) return;
    // After a handoff, wait before taking the door back from a live holder;
    // with no other eligible member online, only space the attempts out.
    const wait =
      (ranked.length > 1 ? this.retryAt : this.lastAttempt + 1500) - Date.now();
    if (wait > 0 && !this.replaceNext) {
      this.schedule(wait);
      return;
    }
    this.lastAttempt = Date.now();
    this.opening = this.open(view, door, secrets).finally(() => {
      this.opening = undefined;
    });
    await this.opening;
  }

  private async open(
    view: RollingView,
    door: DoorRecord,
    secrets: DoorSecrets,
  ) {
    const now = Date.now();
    for (const [origin, until] of this.down)
      if (until <= now) this.down.delete(origin);
    const instances = await this.host.instances();
    const ranked = this.host.sdk.pickForRoom(
      instances,
      "signal",
      unhex(secrets.keys.locator),
      new Set(this.down.keys()),
    );
    // Use replace only when asked to take over, or when the member that
    // announced the door is paused or gone: never against a live holder.
    const announced = this.holder();
    const seated = new Set(view.members.map((m) => m.identity));
    let replace =
      this.replaceNext ||
      (!!announced &&
        announced.holder !== this.host.self &&
        !seated.has(announced.holder));
    this.replaceNext = false;
    for (const instance of ranked) {
      if (this.closed) return;
      let socket: DoorSignaling;
      try {
        socket = this.host.connect
          ? await this.host.connect(instance.roles.signal!.url, instance.origin)
          : await DoorSignaling.connect(instance.roles.signal!.url, {
              timeoutMs: 6000,
            });
      } catch {
        this.down.set(instance.origin, Date.now() + DOWN_MS);
        continue;
      }
      const hosts = operatorHosts(instance);
      this.host.contacted(instance.origin, hosts);
      let outcome = await socket.open(
        secrets.keys.locator,
        secrets.doorKey!,
        replace,
      );
      if (
        outcome.kind === "held" &&
        outcome.doorKey === door.doorKey &&
        !replace &&
        announced &&
        announced.holder !== this.host.self &&
        view.paused?.some((m) => m.identity === announced.holder)
      ) {
        replace = true;
        outcome = await socket.open(
          secrets.keys.locator,
          secrets.doorKey!,
          true,
        );
      }
      if (outcome.kind === "opened") {
        this.hold(socket, door, secrets, instance.origin, hosts);
        return;
      }
      socket.disconnect();
      if (outcome.kind === "held") {
        if (outcome.doorKey !== door.doorKey) {
          // Someone outside the room holds this locator under another key.
          this.squatted = door.epoch;
          this.host.notice("squatted");
          this.retryAt = Date.now() + 60_000;
          return;
        }
        // Another eligible member holds it, or the server still keeps a
        // lost holder's socket: look again shortly.
        this.retryAt = Date.now() + 3000;
        this.schedule(3000);
        return;
      }
      this.down.set(instance.origin, Date.now() + DOWN_MS);
    }
    // No instance would take the door; try again later.
    this.retryAt = Date.now() + 30_000;
    this.schedule(30_000);
  }

  private hold(
    socket: DoorSignaling,
    door: DoorRecord,
    secrets: DoorSecrets,
    origin: string,
    hosts: string[],
  ) {
    const holding: Holding = { epoch: door.epoch, socket, origin, hosts };
    this.holding = holding;
    const view = this.host.view()!;
    socket.onKnock((knock: DoorKnock) => {
      void serveKnock(knock, socket, {
        sdk: this.host.sdk,
        wasmBinary: this.host.wasmBinary,
        origin,
        pin: secrets.keys.pin,
        anchor: view.anchor,
        door,
        doorKey: secrets.doorKey!,
        refusals: this.refusals,
        admit: this.host.admit,
      });
    });
    socket.onReplaced(() => {
      // Another eligible member took the door with the same key.
      if (this.holding === holding) this.holding = undefined;
      socket.disconnect();
      this.retryAt = Date.now() + 30_000;
      this.host.changed();
    });
    void socket.closedAt.then(() => {
      if (this.holding !== holding) return;
      this.holding = undefined;
      this.host.announce(null);
      this.host.changed();
      // The socket dropped: open again, at the next rank if this one died.
      this.down.set(origin, Date.now() + 2000);
      this.schedule(1500);
    });
    this.host.announce({ epoch: door.epoch, origin });
    this.host.changed();
  }

  /** Stop holding. With `forget`, close the door at the server at once. */
  async release(forget = false) {
    const holding = this.holding;
    if (!holding) return;
    this.holding = undefined;
    if (forget) {
      const secrets = this.host.secrets();
      if (secrets)
        await holding.socket.close(secrets.keys.locator).catch(() => {});
    }
    holding.socket.disconnect();
    this.host.announce(null);
    this.host.changed();
  }

  /** Before this member leaves: pass the door to the next-ranked member. */
  async leave() {
    const view = this.host.view();
    const door = view?.door;
    if (this.holding && view && door?.state === "on") {
      const next = (await this.ranked(view, door)).find(
        (id) => id !== this.host.self,
      );
      if (next) this.host.pass(next, door.epoch);
    }
  }

  close() {
    this.closed = true;
    clearTimeout(this.timer);
    this.holding?.socket.disconnect();
    this.holding = undefined;
  }
}
