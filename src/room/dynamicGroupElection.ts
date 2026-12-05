import { isRollingDigest } from "./rollingGroupProtocol";
import {
  isSignature,
  rollingBytes,
  rollingHash,
  verifyRollingSignature,
  type RollingSigner,
} from "./rollingGroupKeys";
import { rollingContextFields } from "./rollingGroupContext";
import { rollingMajority, type RollingView } from "./rollingGroupRecords";
import type { DynamicFrame } from "./dynamicGroupLink";

type Report = {
  from: string;
  revision: number;
  links: string[];
  signature: string;
};
type Choice = { candidate: string; digest: string };
type Runtime = {
  signer: RollingSigner;
  current: () => RollingView | undefined;
  online: (id: string) => boolean;
  neighbors: () => string[];
  send: (id: string, frame: DynamicFrame) => Promise<void>;
  changed: () => void;
};
const fields = (
  v: RollingView,
  from: string,
  revision: number,
  links: string[],
) => [...rollingContextFields(v), from, revision, links];

/** Before reserving any membership vote, agree which survivor can actually
 * collect the quorum. Reports contain certified room keys, never addresses.
 * The room certificate still needs each voter's own ordinary signed ballot.
 */
export class GroupElection {
  private head?: string;
  private reports = new Map<string, Report>();
  private prepares = new Map<string, string>();
  private choice?: Choice;
  private announced = "";
  private work: Promise<void> = Promise.resolve();
  private streams = new Map<string, Map<string, Report>>();
  constructor(private r: Runtime) {}
  reset() {
    this.head = undefined;
    this.reports.clear();
    this.prepares.clear();
    this.choice = undefined;
    this.announced = "";
    this.streams.clear();
  }
  selected(v: RollingView) {
    return v.head === this.head ? this.choice?.candidate : undefined;
  }
  prepared(v: RollingView) {
    return (
      this.selected(v) === this.r.signer.identity &&
      [...this.prepares].filter(
        ([id, digest]) => digest === this.choice!.digest && this.r.online(id),
      ).length >= rollingMajority(v.members.length)
    );
  }
  private current(v: RollingView) {
    return (
      this.r.current() === v &&
      v.members.length > 2 &&
      this.r.signer.identity !== v.host
    );
  }
  private sendReport(to: string, report: Report) {
    const head = this.head;
    if (!head || !this.r.online(to)) return;
    const existing = this.streams.get(to);
    if (existing) {
      existing.set(report.from, report);
      return;
    }
    const queue = new Map([[report.from, report]]);
    this.streams.set(to, queue);
    // Flow-control catch-up on one edge and coalesce repeated reports from
    // the same member. A large component never queues its entire snapshot on
    // the data channel in one synchronous burst.
    void (async () => {
      try {
        while (
          this.streams.get(to) === queue &&
          queue.size &&
          this.head === head &&
          this.r.online(to)
        ) {
          const [from, next] = queue.entries().next().value!;
          queue.delete(from);
          await this.r.send(to, {
            kind: "election-report",
            head,
            report: next,
          });
        }
      } catch {
        /* Changes to another verified edge can still carry the report. */
      } finally {
        if (this.streams.get(to) === queue) this.streams.delete(to);
      }
    })();
  }
  private broadcast(report: Report, except?: string) {
    for (const id of this.r.neighbors())
      if (id !== except && id !== this.r.current()?.host)
        this.sendReport(id, report);
  }
  private enqueue(f: () => Promise<void>) {
    const op = this.work.then(f);
    this.work = op.catch(() => {});
    return op;
  }
  async refresh() {
    return this.enqueue(async () => {
      const v = this.r.current();
      if (!v || !this.current(v) || this.r.online(v.host)) return;
      if (this.head !== v.head) {
        this.reset();
        this.head = v.head;
      }
      const me = this.r.signer.identity,
        links = this.r
          .neighbors()
          .filter((id) => id !== v.host)
          .sort(),
        previous = this.reports.get(me);
      if (!previous || links.join() !== previous.links.join()) {
        const revision = (previous?.revision ?? 0) + 1;
        const signature = await this.r.signer.sign(
          rollingBytes("election-reachability", fields(v, me, revision, links)),
        );
        if (!this.current(v) || this.r.online(v.host)) return;
        const report = { from: me, revision, links, signature };
        this.reports.set(me, report);
        this.broadcast(report);
        if (!previous)
          for (const known of this.reports.values())
            if (known.from !== me) this.broadcast(known);
      }
      await this.choose(v);
    });
  }
  receive(source: string, f: DynamicFrame) {
    return this.enqueue(async () => {
      const v = this.r.current();
      if (
        !v ||
        !this.current(v) ||
        !this.r.online(source) ||
        f.head !== v.head ||
        source === v.host
      )
        return;
      if (this.head !== v.head) {
        this.reset();
        this.head = v.head;
      }
      if (f.kind === "election-prepare") {
        if (
          typeof f.digest !== "string" ||
          !isRollingDigest(f.digest) ||
          f.candidate !== this.r.signer.identity
        )
          return;
        this.prepares.set(source, f.digest);
        this.r.changed();
        return;
      }
      const claimed = f.report as Report | undefined;
      if (
        !claimed ||
        claimed.from === this.r.signer.identity ||
        claimed.from === v.host ||
        !v.members.some((m) => m.identity === claimed.from) ||
        !Number.isSafeInteger(claimed.revision) ||
        claimed.revision < 1 ||
        !isSignature(claimed.signature) ||
        !Array.isArray(claimed.links) ||
        claimed.links.length > v.members.length - 2
      )
        return;
      const previous = this.reports.get(claimed.from);
      if (previous && previous.revision >= claimed.revision) return;
      const members = new Set(v.members.map((m) => m.identity));
      if (
        claimed.links.some(
          (id, i) =>
            !members.has(id) ||
            id === claimed.from ||
            id === v.host ||
            (i > 0 && id <= claimed.links[i - 1]),
        )
      )
        return;
      await verifyRollingSignature(
        claimed.from,
        rollingBytes(
          "election-reachability",
          fields(v, claimed.from, claimed.revision, claimed.links),
        ),
        claimed.signature,
      );
      if (!this.current(v)) return;
      this.reports.set(claimed.from, claimed);
      if (this.r.online(v.host)) return;
      this.broadcast(claimed, source);
      // A late neighbor may have missed the announcements made before it
      // observed the previous coordinator's disconnect.
      if (!previous && claimed.from === source) {
        for (const report of this.reports.values())
          if (report.from !== source) this.sendReport(source, report);
      }
      await this.choose(v);
    });
  }
  private async choose(v: RollingView) {
    const me = this.r.signer.identity;
    if (this.r.online(v.host) || !this.reports.has(me)) return;
    const component = new Set([me]);
    for (const id of component) {
      const row = this.reports.get(id);
      // Wait until every named neighbor has reported the same reciprocal
      // edge. A partly observed graph must never lock a member to a nominee.
      if (!row) {
        this.choice = undefined;
        return;
      }
      for (const peer of row.links) {
        if (!this.reports.get(peer)?.links.includes(id)) {
          this.choice = undefined;
          return;
        }
        component.add(peer);
      }
    }
    const order = v.members
      .map((m) => m.identity)
      .filter((id) => component.has(id));
    if (order.length < rollingMajority(v.members.length)) {
      this.choice = undefined;
      return;
    }
    let candidate = order[0];
    for (const id of order)
      if (
        this.reports.get(id)!.links.length >
        this.reports.get(candidate)!.links.length
      )
        candidate = id;
    if (
      this.reports.get(candidate)!.links.length + 1 <
      rollingMajority(v.members.length)
    ) {
      this.choice = undefined;
      return;
    }
    const digest = await rollingHash("election-component", [
      ...rollingContextFields(v),
      order.map((id) => [id, this.reports.get(id)!.links]),
    ]);
    if (!this.current(v) || this.r.online(v.host)) return;
    const previous = this.choice?.digest;
    this.choice = { candidate, digest };
    if (candidate === me) this.prepares.set(me, digest);
    else if (this.announced !== digest && this.r.online(candidate)) {
      this.announced = digest;
      await this.r
        .send(candidate, {
          kind: "election-prepare",
          head: v.head,
          candidate,
          digest,
        })
        .catch(() => {
          this.announced = "";
        });
    }
    if (previous !== digest) this.r.changed();
  }
}
