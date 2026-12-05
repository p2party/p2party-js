import { deferred } from "./volunteerChannels";
import {
  signRollingProbe,
  verifyRollingProbe,
  signRollingLoss,
  verifyRollingLoss,
  signRollingAlive,
  verifyRollingAlive,
  ROLLING_PROBE_GRACE_MS,
  ROLLING_PROBE_TTL_MS,
  type RollingDisconnect,
  type RollingProbe,
  type RollingLoss,
  type RollingView,
  type RollingSigner,
} from "./rollingGroupMembership";
import type { DynamicFrame } from "./dynamicGroupLink";

type Evidence = {
  challenge: RollingProbe;
  challengeUnanswered: string;
  lossEvidence: RollingLoss[];
};
/** "answered": the member signed a reply through a neighbour or this tab
 * reaches it, so it is still here. "unanswered": a complete round at this
 * head got no reply; `evidence` holds two witnesses that lost their own link,
 * when there were two. "inconclusive": no round could run or finish (another
 * head, the coordinator as target, no neighbour, a group under four). It is
 * never a reason to pause. */
export type ProbeOutcome =
  | { status: "answered" }
  | { status: "unanswered"; evidence?: Evidence }
  | { status: "inconclusive" };
const INCONCLUSIVE: ProbeOutcome = Object.freeze({ status: "inconclusive" });
type Round = {
  view: RollingView;
  probe: RollingProbe;
  via: string[];
  losses: Map<string, RollingLoss>;
  answered: boolean;
  alive: ReturnType<typeof deferred<void>>;
};
type Runtime = {
  signer: RollingSigner;
  current: () => RollingView | undefined;
  online: (id: string) => boolean;
  lossTime: (id: string) => number | undefined;
  observedLoss: (id: string) => boolean;
  witnesses: () => string[];
  send: (id: string, f: DynamicFrame) => Promise<void>;
};
/** A suspect is not a departure certificate. Each voter originates its own
 * fresh, room-bound probe. Only witnesses that previously authenticated the
 * target and personally lost that edge can corroborate an absence. */
export class GroupLossChecks {
  private round?: Round;
  private recent?: Round;
  // One round runs at a time. A probe for another target or head waits for
  // its turn; a second probe for the same target and head shares the first.
  private queue: Promise<unknown> = Promise.resolve();
  private pending = new Map<
    string,
    { view: RollingView; result: Promise<ProbeOutcome> }
  >();
  // At most one recent request per certified participant at this epoch.
  private seen = new Map<
    string,
    { nonce: string; at: number; paths: Map<string, number> }
  >();
  constructor(private runtime: Runtime) {}
  reset() {
    this.round?.alive.resolve();
    this.round = undefined;
    this.recent = undefined;
    this.pending.clear();
    this.seen.clear();
  }
  /** Ask the member, through every authenticated neighbour, to answer. */
  probe(view: RollingView, target: string): Promise<ProbeOutcome> {
    const shared = this.pending.get(target);
    if (shared?.view === view) return shared.result;
    const run = () => this.check(view, target).catch(() => INCONCLUSIVE);
    const result = this.queue.then(run, run);
    this.queue = result;
    this.pending.set(target, { view, result });
    void result.finally(() => {
      if (this.pending.get(target)?.result === result)
        this.pending.delete(target);
    });
    return result;
  }
  private async check(
    view: RollingView,
    target: string,
  ): Promise<ProbeOutcome> {
    const r = this.runtime,
      via = [...new Set(r.witnesses())].filter(
        (id) => id !== target && id !== r.signer.identity && r.online(id),
      );
    // Coordinator changes are elections, not probes.
    if (r.current() !== view || target === view.host) return INCONCLUSIVE;
    if (r.online(target)) return { status: "answered" };
    // A signed challenge needs an ordinary member in a group of four or more.
    if (view.members.length < 4 || !via.length) return INCONCLUSIVE;
    const probe = await signRollingProbe(view, r.signer, target);
    if (r.current() !== view) return INCONCLUSIVE;
    const round: Round = {
      view,
      probe,
      via,
      losses: new Map(),
      answered: false,
      alive: deferred<void>(),
    };
    this.round = round;
    this.recent = round;
    const send = () => {
      for (const peer of via)
        void r.send(peer, { kind: "probe-check", probe }).catch(() => {});
    };
    send();
    const retry = setTimeout(send, Math.floor(ROLLING_PROBE_GRACE_MS / 2));
    let timer: ReturnType<typeof setTimeout>;
    try {
      await Promise.race([
        round.alive.promise,
        new Promise<void>((ok) => {
          timer = setTimeout(ok, ROLLING_PROBE_GRACE_MS + 750);
        }),
      ]);
      if (round.answered || r.online(target)) return { status: "answered" };
      if (r.current() !== view || this.round !== round) return INCONCLUSIVE;
      const observed = [...round.losses.values()].filter((w) =>
        r.online(w.from),
      );
      return observed.length >= 2
        ? {
            status: "unanswered",
            evidence: {
              challenge: probe,
              challengeUnanswered: target,
              lossEvidence: observed.slice(0, 2),
            },
          }
        : { status: "unanswered" };
    } finally {
      clearTimeout(retry);
      clearTimeout(timer!);
      if (this.round === round) this.round = undefined;
    }
  }
  async receive(source: string, f: DynamicFrame) {
    const r = this.runtime,
      v = r.current();
    if (!v || !r.online(source)) return;
    if (f.kind === "probe-loss" || f.kind === "probe-alive") {
      const round =
        this.round ?? (f.kind === "probe-alive" ? this.recent : undefined);
      if (!round || round.view !== v || f.nonce !== round.probe.nonce) {
        // A live target replies to the witness that relayed the request. Only
        // that target's authenticated edge may return an answer to a voter.
        if (
          f.kind === "probe-alive" &&
          typeof f.voter === "string" &&
          f.target === source &&
          this.seen.get(f.voter)?.nonce === f.nonce &&
          r.online(f.voter)
        )
          await r.send(f.voter, f).catch(() => {});
        return;
      }
      if (!round.via.includes(source)) return;
      if (f.kind === "probe-loss") {
        const loss = await verifyRollingLoss(v, round.probe, f.answer);
        if (this.round === round && loss.from === source)
          round.losses.set(source, loss);
      } else {
        await verifyRollingAlive(v, round.probe, f.answer);
        round.answered = true;
        if (this.recent === round) this.recent = undefined;
        if (this.round === round) {
          this.round = undefined;
          round.alive.resolve();
        }
      }
      return;
    }
    if (f.kind !== "probe-check" && f.kind !== "probe-forward") return;
    const raw = f.probe as RollingProbe | undefined;
    if (
      !raw ||
      raw.head !== v.head ||
      typeof raw.from !== "string" ||
      typeof raw.target !== "string" ||
      raw.from === raw.target
    )
      return;
    if (
      (f.kind === "probe-check" && source !== raw.from) ||
      (f.kind === "probe-forward" && raw.target !== r.signer.identity)
    )
      return;
    const previous = this.seen.get(raw.from);
    const now = Date.now();
    if (previous) {
      if (
        previous.nonce !== raw.nonce &&
        now - previous.at < ROLLING_PROBE_GRACE_MS
      )
        return;
      if (previous.nonce === raw.nonce) {
        const prior = previous.paths.get(source);
        if (
          (prior !== undefined && now - prior < 500) ||
          (prior === undefined && previous.paths.size >= 3)
        )
          return;
      }
    }
    const probe = await verifyRollingProbe(v, raw);
    if (r.current() !== v) return;
    const record =
      previous &&
      previous.nonce === probe.nonce &&
      now - previous.at <= ROLLING_PROBE_TTL_MS
        ? previous
        : { nonce: probe.nonce, at: now, paths: new Map<string, number>() };
    record.paths.set(source, now);
    this.seen.set(probe.from, record);
    if (probe.target === r.signer.identity) {
      const answer = await signRollingAlive(v, r.signer, probe);
      if (r.current() === v)
        await r
          .send(source, {
            kind: "probe-alive",
            nonce: probe.nonce,
            voter: probe.from,
            target: probe.target,
            answer,
          })
          .catch(() => {});
    } else if (r.online(probe.target)) {
      await r
        .send(probe.target, { kind: "probe-forward", probe })
        .catch(() => {});
    } else if (r.observedLoss(probe.target)) {
      const answer = await signRollingLoss(
        v,
        r.signer,
        probe,
        r.lossTime(probe.target)!,
      );
      if (r.current() === v && r.observedLoss(probe.target))
        await r
          .send(source, { kind: "probe-loss", nonce: probe.nonce, answer })
          .catch(() => {});
    }
  }
}

/** What a voter may cite to pause `departed`'s seat. `ownLoss`: this voter's
 * own authenticated direct link to it dropped involuntarily, past the grace
 * period. `observation`: a disconnect signed for this head by a member that
 * had a direct link, verified by the caller. A voter that still reaches the
 * member, or whose probe was answered, never pauses it. A probe that went
 * unanswered or was inconclusive is never a reason on its own. */
export function pauseGrounds(input: {
  departed: string;
  reachable: boolean;
  ownLoss: boolean;
  observation?: RollingDisconnect;
  probe?: ProbeOutcome;
}):
  | { disconnectedMember: string }
  | { observedDisconnect: RollingDisconnect }
  | undefined {
  if (input.reachable || input.probe?.status === "answered") return;
  if (input.ownLoss) return { disconnectedMember: input.departed };
  if (input.observation?.departed === input.departed)
    return { observedDisconnect: input.observation };
  return undefined;
}

export const PAUSE_AFTER_RESTORE_MS = 30_000;
/** Pause rounds per seat: one per certified head, and none within 30 s of
 * the seat's restore. */
export class PauseLimiter {
  private heads = new Map<string, string>();
  private restoredAt = new Map<string, number>();
  constructor(private readonly quietMs = PAUSE_AFTER_RESTORE_MS) {}
  /** The paused seat came back. */
  restored(id: string, now = Date.now()) {
    this.restoredAt.set(id, now);
    this.heads.delete(id);
  }
  /** How long before a pause of `id` may be proposed or voted for. */
  quiet(id: string, now = Date.now()) {
    const at = this.restoredAt.get(id);
    return at === undefined ? 0 : Math.max(0, at + this.quietMs - now);
  }
  /** Begin a pause round for `id` at `head`. False during the quiet period
   * or when a round for this seat already began at this head. */
  start(id: string, head: string, now = Date.now()) {
    if (this.quiet(id, now) > 0 || this.heads.get(id) === head) return false;
    this.heads.set(id, head);
    return true;
  }
}
