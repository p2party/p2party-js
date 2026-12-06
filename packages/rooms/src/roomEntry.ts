/**
 * Join a room by its invitation link: one entry, two ways in.
 *
 * The private introduction through the link's stores is tried first. If it
 * has not admitted this browser within a short budget, the door of the same
 * link (linkDoor.ts) is tried as well, at the signal role of the operator
 * that runs those introductions; whichever admits first wins and the other
 * stops. Nothing is asked of the person: the door is the automatic fallback
 * into the same room, for a network where the stores are blocked or slow.
 *
 * Every attempt is the same identity ({@link JoinSeat}), so the two ways
 * can end in one seat only: a room that has added this identity refuses to
 * add it again, and a second arrival of it is that member returning to its
 * seat. One room session answers one invitation at a time; when the door
 * offers its link, this entry drops an introduction that is still waiting
 * (`abandonInvite`) and leaves one that the room is already certifying to
 * finish.
 */
import { describeProblem, type ConnectionProblem } from "./connectionProblems";
import { enterThroughDoor, type DoorArrival } from "./doorAdmission";
import type { DynamicGroup } from "./dynamicGroupTransport";
import type { GroupEntry } from "./groupIntroduction";
import { memorySeat, type JoinSeat } from "./joinSeat";
import { linkDoorInstances } from "./linkDoor";
import { waitForService as pause } from "./hostedBlindChat";

/** How long the private introduction runs alone before the link's door is
 * tried as well. */
export const LINK_PRIVATE_MS = 6000;

/**
 * Where a join by link is: `introducing` (the private introduction, with
 * its own wording as `detail`), then, if the link's door is tried, the
 * steps of any door (`finding`, `checking`, `confirming`, `waiting`,
 * `retrying`). `retrying` is also an attempt of the whole entry that failed
 * and is tried again.
 */
export type LinkStep =
  "introducing" | Parameters<NonNullable<DoorArrival["onStep"]>>[0];

export type LinkArrival = Pick<DoorArrival, "sdk" | "module" | "connect"> & {
  /** The link this browser opened, as `readGroupEntry` gives it. */
  entry: GroupEntry;
  /**
   * Make this browser's room for one attempt: `createDynamicGroup` with
   * `restored`, and with `door.instances` so that R1 applies. Every attempt
   * gets the same identity.
   */
  room(restored: Awaited<ReturnType<JoinSeat["own"]>>): Promise<DynamicGroup>;
  /** Where the join keeps its identity: a `GroupReload` keeps it across a
   * reload. Without it the identity lives as long as this call. */
  seat?: JoinSeat;
  /** Signal-role entries of the signed directory. Without them, or when
   * none belongs to the link's operator, there is no door to fall back to. */
  instances?: DoorArrival["instances"];
  /** Whether the introduction may use the room's lookup servers. */
  lookup: boolean;
  lookupUrls?: string[];
  /** The private introduction's head start (6 s). */
  privateMs?: number;
  /** How long the entry keeps trying (10 minutes). */
  patienceMs?: number;
  signal: AbortSignal;
  onStep?(step: LinkStep, detail?: string, problem?: ConnectionProblem): void;
  /** The private introduction: groupIntroduction.ts `enterGroup` unless a
   * test passes its own. */
  introduce?: (typeof import("./groupIntroduction"))["enterGroup"];
};
export type LinkJoin = {
  group: DynamicGroup;
  /** The way that admitted this browser. */
  path: "introduction" | "link-door";
  /** The signaling instance of the door, when that was the way. */
  origin?: string;
};

/** The failure to report when every way failed: one that another attempt
 * cannot fix, else the last. */
function worst(error: unknown): unknown {
  if (!(error instanceof AggregateError)) return error;
  return (
    error.errors.find((e) => !describeProblem(e).retry) ?? error.errors.at(-1)
  );
}

export async function joinByLink(options: LinkArrival): Promise<LinkJoin> {
  const { entry, signal } = options;
  const ownSeat = options.seat ? undefined : memorySeat();
  const seat = options.seat ?? ownSeat!;
  const deadline = Date.now() + (options.patienceMs ?? 10 * 60_000);
  // A link's door is held only at the operator of its introductions. This
  // says whether there is one and which origins this browser contacts;
  // enterThroughDoor finds the same instances in the same directory. It is
  // given the directory, never this list: the stores' origin that names the
  // operator's key usually has no signal role, and is not in it.
  const doors =
    entry.authority && options.instances
      ? linkDoorInstances(entry, options.instances)
      : [];
  let current: DynamicGroup | undefined;
  const room = async () => {
    const group = await options.room(await seat.own());
    // R1: this browser reaches the link's operator for the introduction,
    // so it has contacted the operator that also holds the link's door.
    for (const instance of doors) group.enteredThrough(instance.origin);
    return group;
  };

  async function attempt(first: boolean): Promise<LinkJoin> {
    const mine = (current = await room());
    const stop = new AbortController();
    const privately = new AbortController();
    const active = AbortSignal.any([signal, stop.signal]);
    // How the introduction ended, once it has.
    let introduced = false,
      ended = false;
    const enterGroup =
      options.introduce ?? (await import("./groupIntroduction")).enterGroup;
    const introduction = enterGroup({
      group: mine,
      entry,
      host: false,
      lookup: options.lookup,
      lookupUrls: options.lookupUrls,
      signal: AbortSignal.any([active, privately.signal]),
      onStep: (detail, problem) =>
        options.onStep?.("introducing", detail, problem),
    }).then((): LinkJoin => ({ group: mine, path: "introduction" }));
    const over = introduction.then(
      () => {
        introduced = true;
      },
      () => {
        ended = true;
      },
    );
    const ways = [introduction];
    if (doors.length) {
      const { authority } = entry;
      ways.push(
        (async (): Promise<LinkJoin> => {
          // The introduction's head start; none once it has failed, or on
          // a later attempt.
          await Promise.race([
            pause(first ? (options.privateMs ?? LINK_PRIVATE_MS) : 0, active),
            over,
          ]);
          if (introduced) return introduction;
          const entered = await enterThroughDoor({
            sdk: options.sdk,
            module: options.module,
            connect: options.connect,
            link: { ...entry, authority: authority! },
            instances: options.instances!,
            seatFor: seat,
            keepsRoom: true,
            signal: active,
            patienceMs: Math.max(0, deadline - Date.now()),
            onStep: options.onStep,
            // The door offered a link. Answer it with the room this entry
            // has, unless the introduction got further.
            group: async (_invite, origin) => {
              let group = current!;
              if (!group.abandonInvite()) {
                // Nothing to drop. The room is certifying this browser over
                // the introduction, which then finishes first; this knock
                // fails and the door is asked again.
                if (introduced || (group === mine && !ended))
                  throw Error("The introduction is being certified.");
                // Or that session's join failed: the same identity, again.
                group.close();
                group = current = await room();
              }
              privately.abort(Error("This browser took its link's door."));
              group.enteredThrough(origin);
              return group;
            },
          });
          return { group: current!, path: "link-door", origin: entered.origin };
        })(),
      );
    }
    try {
      return await Promise.any(ways);
    } catch (error) {
      throw worst(error);
    } finally {
      stop.abort(Error("The entry ended."));
    }
  }

  try {
    for (let wait = 1000, first = true; ; first = false) {
      signal.throwIfAborted();
      try {
        return await attempt(first);
      } catch (error) {
        signal.throwIfAborted();
        current?.close();
        current = undefined;
        const { retry, message, problem } = describeProblem(error);
        if (!retry || Date.now() + wait > deadline) throw error;
        options.onStep?.("retrying", message, problem);
        await pause(wait, signal);
        wait = Math.min(15_000, wait * 2);
      }
    }
  } finally {
    ownSeat?.wipe();
  }
}
