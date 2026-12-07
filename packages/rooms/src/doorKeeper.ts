/**
 * Holding a room's door (spec sections 4.2 and 5): its words-and-PIN door,
 * or the door of its live invitation link (linkDoor.ts). The host says
 * which door this keeper is for ({@link DoorKeeperHost.door}); everything
 * below is the same for both. A link's door has one eligible holder, the
 * coordinator, so nothing is passed or announced for it.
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
 *   holder gets `doorReplaced` naming the same key and closes its socket.
 *   That is the only handoff: a `doorReplaced` this browser did not ask for
 *   is checked at once (below), and one under another key is a squat.
 * - Socket lost: the server keeps the door's key for 120 s; the next
 *   member, once it observes the holder's link loss, reopens with the same
 *   key, which only the certified key can do in that grace.
 * - Partition: a holder still on the server but lost to the room is swapped
 *   with `replace` only once its pause is certified.
 * - Squatting: a door held or taken under another key belongs to someone
 *   outside the room, and so does one taken under the certified key that no
 *   eligible holder of the room announces. The holder stands aside at once,
 *   tells the room it stopped, and the room turns its door on again with new
 *   words and a new key (`notice("squatted")`).
 * - Lower ranks: a holder looks at the other instances pickForRoom ranks in
 *   the top three, soon after it opens and then every few minutes, with a
 *   `doorOpen` that it closes at once when it succeeds. A door there under
 *   another key is a squat. An arrival never falls past a rank that answers
 *   (doorAdmission.ts), so a squatter there only gets arrivals when the
 *   ranks above it are absent, and the holder finds it.
 * - Instance death: the holder marks the instance down for ten minutes and
 *   opens at the next rank.
 * - The door closes while the room's door words are stale (a member left for
 *   good), and while the coordinator cannot admit (it keeps its address from
 *   other members, R2).
 */
import { sha512 } from "@p2party/crypto";
import { pickForRoom } from "@p2party/net";
import type { OneRoomDoorKeys } from "./oneRoomKeys";
import type { GroupEnvelopeModule } from "./groupEnvelopeApi";
import type { DoorRecord, RollingView } from "./rollingGroupMembership";
import {
  DoorSignaling,
  type DoorKnock,
  type DoorOpenOutcome,
  type DoorSigningKey,
} from "./doorSignaling";
import { DoorRefusals } from "./doorSession";
import {
  serveKnock,
  type DoorInstance,
  type DoorRequest,
} from "./doorAdmission";
import type { IntroductionCarrier } from "./linkExchange";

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
/**
 * - `squatted`: someone outside the room holds or took this door;
 * - `rotated`: the room turned its door on again with new words and a new
 *   key, after a squat or after a member left for good;
 * - `closed`: a member that knew the words left and no eligible holder
 *   remains, so the room closed its door;
 * - `absent`: nobody holds the door;
 * - `link-squatted`: someone else that has the room's invitation link holds
 *   that link's door. Guests still join by the link's introduction; make a
 *   new link to have the automatic fallback back.
 */
export type DoorNotice =
  "squatted" | "rotated" | "closed" | "absent" | "link-squatted";

/** What a holder needs of a door's secrets, typed or derived from a link. */
export type HeldSecrets = Pick<DoorSecrets, "epoch" | "doorKey"> & {
  keys: Pick<OneRoomDoorKeys, "pin" | "locator">;
};
/** The door a keeper is for, as every member that knows of it sees it. */
export type KeptDoor = {
  /** The certified record, or the one both ends derive from a link. */
  record: DoorRecord;
  /** The members that may hold it. */
  holders: readonly string[];
  /** Its words are stale: it admits nobody until it is turned on again. */
  stale?: boolean;
};

export type DoorKeeperHost = {
  self: string;
  module: GroupEnvelopeModule;
  wasmBinary?: ArrayBuffer | Uint8Array;
  /** Address lookup already authorized for this room and this holder. */
  lookupUrls?(): string[];
  view(): RollingView | undefined;
  /** The door this keeper is for, if the room has it now. */
  door(): KeptDoor | undefined;
  /** A member this browser can reach now, directly or through the coordinator. */
  reachable(id: string): boolean;
  secrets(): HeldSecrets | undefined;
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
  /** The coordinator admits members now (false while it keeps its address
   * from other members, R2): the door closes otherwise. */
  admitting?(): boolean;
  /** How often a holder looks at the other top-ranked instances. */
  probeMs?: number;
  /** The door's refusals: a window of guesses at the words-and-PIN door;
   * only the bound on knocks in flight at a link's door, whose secret is
   * not guessed. */
  refusals?: DoorRefusals;
};

const DOWN_MS = 10 * 60_000;
/** A holder replaced without asking reopens after this long. */
const SETTLE_MS = 3000;
/** A replacement this browser did not ask for counts this long. */
const REPLACED_MS = 2 * 60_000;
/** A pass this browser sent explains a replacement for this long. */
const PASS_MS = 60_000;
const PROBE_MS = 3 * 60_000;
/** After a `doorOpen` that got no answer, the next attempt waits this long. */
const UNANSWERED_MS = 1500;
/** Unanswered opens in a row before an instance counts as down. */
const UNANSWERED_TRIES = 3;
const utf8 = new TextEncoder();

/** The holder ranking of one member at one door epoch. */
export async function doorRank(
  anchor: string,
  epoch: number,
  identity: string,
): Promise<string> {
  return (
    await sha512(utf8.encode(`${anchor}\0${String(epoch)}\0${identity}`))
  ).toHex();
}

/** The host of a STUN or TURN URL, lowercase, without IPv6 brackets. */
export function iceUrlHost(url: string): string | undefined {
  const match = /^(?:stuns?|turns?):(?:\[([0-9a-f:.]+)\]|([^:?/[\]]+))/iu.exec(
    url,
  );
  return (match?.[1] ?? match?.[2])?.toLowerCase();
}
/** Hosts an operator's descriptor names: signaling, lookup and relay. */
export function operatorHosts(instance: DoorInstance): string[] {
  const hosts = new Set<string>();
  const add = (url: string) => {
    const ice = iceUrlHost(url);
    if (ice) hosts.add(ice);
    else if (URL.canParse(url))
      hosts.add(new URL(url).hostname.toLowerCase().replace(/^\[|\]$/gu, ""));
  };
  add(instance.origin);
  if (instance.roles.signal) add(instance.roles.signal.url);
  for (const url of instance.roles.lookup?.urls ?? []) add(url);
  for (const url of instance.roles.relay?.urls ?? []) add(url);
  return [...hosts];
}

type Holding = {
  epoch: number;
  /** The locator the door is open at, to close it there. */
  locator: string;
  socket: DoorSignaling;
  origin: string;
  hosts: string[];
};

export class DoorKeeper {
  private holding?: Holding;
  private opening?: Promise<void>;
  private readonly down = new Map<string, number>();
  private readonly ranks = new Map<string, string>();
  private readonly refusals: DoorRefusals;
  private readonly heard = new Map<string, DoorHeld>();
  private timer?: ReturnType<typeof setTimeout>;
  private retryAt = 0;
  private lastAttempt = 0;
  /** The door epoch a squatter holds: stand aside until the words change. */
  private squatted?: number;
  private replaceNext = false;
  private passedTo?: string;
  private passedAt = 0;
  /** When a replacement this browser did not ask for took its door. */
  private replacedAt = 0;
  /** Opens met by the certified key that no eligible holder announced. */
  private heldTries = 0;
  /** Opens in a row that got no answer, by instance. */
  private readonly unanswered = new Map<string, number>();
  private probeTimer?: ReturnType<typeof setTimeout>;
  private closed = false;
  constructor(private readonly host: DoorKeeperHost) {
    this.refusals = host.refusals ?? new DoorRefusals();
  }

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
    const epoch = this.host.door()?.record.epoch;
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
    const door = this.host.door();
    const holders = new Set(door?.holders);
    for (const [id, held] of this.heard)
      if (held.epoch !== door?.record.epoch || !holders.has(id))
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
  /** The eligible holder, other than this browser, that announced the door
   * and is in the room now: seated, not paused and reachable. */
  private liveHolder(view: RollingView): DoorHeld | undefined {
    const held = this.holder();
    if (
      !held?.origin ||
      held.holder === this.host.self ||
      !view.members.some((m) => m.identity === held.holder) ||
      !this.host.reachable(held.holder)
    )
      return undefined;
    return held;
  }
  /** Someone outside the room holds this epoch's door. */
  private squat(epoch: number) {
    this.heldTries = 0;
    this.replacedAt = 0;
    if (this.squatted === epoch) return;
    this.squatted = epoch;
    void this.release();
    this.host.notice("squatted");
  }
  /** A holder asked this browser to take the door over. */
  takeOver(epoch: number) {
    if (this.host.door()?.record.epoch !== epoch) return;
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
  private async ranked(view: RollingView, { record: door, holders }: KeptDoor) {
    const paused = new Set((view.paused ?? []).map((m) => m.identity));
    const online = holders.filter(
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
    const kept = view && this.host.door();
    const door = kept?.record;
    const secrets = this.host.secrets();
    if (
      !view ||
      !kept ||
      door?.state !== "on" ||
      kept.stale ||
      this.host.admitting?.() === false ||
      !secrets?.doorKey ||
      secrets.epoch !== door.epoch ||
      !kept.holders.includes(this.host.self)
    ) {
      await this.release(true);
      return;
    }
    if (this.holding && this.holding.epoch !== door.epoch)
      await this.release(true);
    if (this.squatted === door.epoch) {
      await this.release();
      return;
    }
    const ranked = await this.ranked(view, kept);
    const first = ranked[0];
    if (first !== this.host.self) {
      // Another eligible member ranks first: hand the door to it once.
      if (this.holding && first && this.passedTo !== first) {
        this.passedTo = first;
        this.passedAt = Date.now();
        this.host.pass(first, door.epoch);
      }
      return;
    }
    this.passedTo = undefined;
    if (this.holding?.socket.isOpen || this.opening) return;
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
    secrets: HeldSecrets,
  ) {
    const now = Date.now();
    for (const [origin, until] of this.down)
      if (until <= now) this.down.delete(origin);
    const instances = await this.host.instances();
    const ranked = pickForRoom(
      instances,
      "signal",
      Uint8Array.fromHex(secrets.keys.locator),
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
      let outcome: DoorOpenOutcome;
      try {
        outcome = await socket.open(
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
      } catch {
        // No answer: the server was closing this socket, or it dropped. Ask
        // the same instance again on a new socket; one that stays silent
        // counts as down, and the door opens at the next rank.
        socket.disconnect();
        const tries = (this.unanswered.get(instance.origin) ?? 0) + 1;
        if (tries < UNANSWERED_TRIES) {
          this.unanswered.set(instance.origin, tries);
          this.replaceNext = replace;
          this.schedule(UNANSWERED_MS);
          return;
        }
        this.unanswered.delete(instance.origin);
        this.down.set(instance.origin, Date.now() + DOWN_MS);
        continue;
      }
      this.unanswered.delete(instance.origin);
      if (outcome.kind === "opened") {
        this.hold(socket, door, secrets, instance.origin, hosts);
        return;
      }
      socket.disconnect();
      if (outcome.kind === "held") {
        if (outcome.doorKey !== door.doorKey) {
          // Someone outside the room holds this locator under another key.
          this.squat(door.epoch);
          return;
        }
        // The certified key holds it. An eligible holder in the room that
        // announced the door: stand aside until it passes the door here.
        if (this.liveHolder(view)) {
          this.heldTries = 0;
          this.retryAt = Date.now() + 30_000;
          this.schedule(30_000);
          return;
        }
        // Nobody in the room says it holds the door. Right after a
        // replacement this browser did not ask for, someone that kept the
        // key took it: a squat, never a retry. Otherwise it may be this
        // browser's own socket from before a reload, or a holder whose
        // announcement is still on its way: take the door with `replace`,
        // a few times at most.
        if (
          (this.replacedAt && Date.now() - this.replacedAt < REPLACED_MS) ||
          ++this.heldTries >= 3
        ) {
          this.squat(door.epoch);
          return;
        }
        this.replaceNext = true;
        this.retryAt = 0;
        this.schedule(1000);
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
    secrets: HeldSecrets,
    origin: string,
    hosts: string[],
  ) {
    const holding: Holding = {
      epoch: door.epoch,
      locator: secrets.keys.locator,
      socket,
      origin,
      hosts,
    };
    this.holding = holding;
    this.heldTries = 0;
    const view = this.host.view()!;
    socket.onKnock((knock: DoorKnock) => {
      void serveKnock(knock, socket, {
        wasmBinary: this.host.wasmBinary,
        lookupUrls: this.host.lookupUrls,
        origin,
        pin: secrets.keys.pin,
        anchor: view.anchor,
        door,
        doorKey: secrets.doorKey!,
        coordinator: () => {
          const current = this.host.view();
          return current?.members.find((m) => m.identity === current.host);
        },
        refusals: this.refusals,
        admit: this.host.admit,
      });
    });
    socket.onReplaced((_locator, doorKey) => {
      if (this.holding !== holding) return;
      this.holding = undefined;
      this.stopProbes();
      socket.disconnect();
      this.host.announce(null);
      this.host.changed();
      if (doorKey !== undefined && doorKey !== door.doorKey) {
        // Taken under another key: a squat, at once.
        this.squat(door.epoch);
        return;
      }
      if (this.passedTo && Date.now() - this.passedAt < PASS_MS) {
        // The member this browser passed the door to took it.
        this.retryAt = Date.now() + 30_000;
        this.schedule(30_000);
        return;
      }
      // Not asked for: look again shortly. An eligible holder announces
      // itself by then; anyone else is a squatter (open() above).
      this.replacedAt = Date.now();
      this.retryAt = 0;
      this.schedule(SETTLE_MS);
    });
    void socket.closedAt.then(() => {
      if (this.holding !== holding) return;
      this.holding = undefined;
      this.stopProbes();
      this.host.announce(null);
      this.host.changed();
      // The socket dropped: open again, at the next rank if this one died.
      this.down.set(origin, Date.now() + 2000);
      this.schedule(1500);
    });
    this.host.announce({ epoch: door.epoch, origin });
    this.host.changed();
    this.scheduleProbe(holding, door, secrets, 2000);
  }

  private stopProbes() {
    clearTimeout(this.probeTimer);
    this.probeTimer = undefined;
  }
  private scheduleProbe(
    holding: Holding,
    door: DoorRecord,
    secrets: HeldSecrets,
    delay: number,
  ) {
    this.stopProbes();
    this.probeTimer = setTimeout(() => {
      this.probeTimer = undefined;
      if (this.closed || this.holding !== holding) return;
      void this.probe(holding, door, secrets)
        .catch(() => {})
        .finally(() => {
          const every = this.host.probeMs ?? PROBE_MS;
          if (this.holding === holding)
            this.scheduleProbe(
              holding,
              door,
              secrets,
              every * (0.8 + 0.4 * Math.random()),
            );
        });
    }, delay);
  }
  /**
   * Look at the other top-ranked instances for this door: open it there and
   * close it at once. A door held there under another key is a squat; under
   * the certified key, another eligible holder holds it there.
   */
  async probe(
    holding: Holding,
    door: DoorRecord,
    secrets: HeldSecrets,
  ): Promise<void> {
    const instances = await this.host.instances();
    const ranked = pickForRoom(
      instances,
      "signal",
      Uint8Array.fromHex(secrets.keys.locator),
      new Set(this.down.keys()),
    ).slice(0, 3);
    for (const instance of ranked) {
      if (
        this.closed ||
        this.holding !== holding ||
        instance.origin === holding.origin
      )
        continue;
      let socket: DoorSignaling;
      try {
        socket = this.host.connect
          ? await this.host.connect(instance.roles.signal!.url, instance.origin)
          : await DoorSignaling.connect(instance.roles.signal!.url, {
              timeoutMs: 6000,
            });
      } catch {
        continue;
      }
      try {
        this.host.contacted(instance.origin, operatorHosts(instance));
        const outcome = await socket.open(
          secrets.keys.locator,
          secrets.doorKey!,
          false,
        );
        if (outcome.kind === "opened")
          await socket.close(secrets.keys.locator).catch(() => {});
        else if (outcome.kind === "held" && outcome.doorKey !== door.doorKey) {
          this.squat(door.epoch);
          return;
        }
      } finally {
        socket.disconnect();
      }
    }
  }

  /** Stop holding. With `forget`, close the door at the server at once. */
  async release(forget = false) {
    const holding = this.holding;
    if (!holding) return;
    this.holding = undefined;
    this.stopProbes();
    if (forget) await holding.socket.close(holding.locator).catch(() => {});
    holding.socket.disconnect();
    this.host.announce(null);
    this.host.changed();
  }

  /** Before this member leaves: pass the door to the next-ranked member. */
  async leave() {
    const view = this.host.view();
    const kept = this.host.door();
    if (this.holding && view && kept?.record.state === "on") {
      const next = (await this.ranked(view, kept)).find(
        (id) => id !== this.host.self,
      );
      if (next) {
        this.passedTo = next;
        this.passedAt = Date.now();
        this.host.pass(next, kept.record.epoch);
      }
    }
  }

  close() {
    this.closed = true;
    clearTimeout(this.timer);
    this.stopProbes();
    this.holding?.socket.disconnect();
    this.holding = undefined;
  }
}
