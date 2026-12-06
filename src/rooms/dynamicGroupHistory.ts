import { isRollingDigest } from "./rollingGroupProtocol";
import {
  beginRollingCertificate,
  type RollingChain,
  type RollingCertificate,
  type RollingView,
} from "./rollingGroupMembership";
import type { DynamicFrame } from "./dynamicGroupLink";
import { GROUP_VOTES_PER_PAGE } from "./dynamicGroupWire";

/** Pull one bounded page from the exact predecessor held by the receiver. */
export function historyPage(
  chain: RollingChain,
  frame: DynamicFrame,
): DynamicFrame | undefined {
  const { epoch, offset, head, goal } = frame;
  if (
    typeof epoch !== "number" ||
    !Number.isSafeInteger(epoch) ||
    epoch < 0 ||
    typeof offset !== "number" ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    !isRollingDigest(goal)
  )
    return;
  const cert = chain.certificates[epoch];
  if (!cert || cert.proposal.parent !== head || offset >= cert.votes.length)
    return;
  const end = Math.min(offset + GROUP_VOTES_PER_PAGE, cert.votes.length);
  return {
    kind: "history-page",
    head,
    goal,
    epoch,
    offset,
    ...(offset === 0
      ? {
          proposal: cert.proposal,
          ...(cert.delegation ? { delegation: cert.delegation } : {}),
        }
      : {}),
    votes: cert.votes.slice(offset, end),
    last: end === cert.votes.length,
  };
}
/** The most certificates one sync reads: a bound on the work a peer can
 * ask of this browser, far above any room's history. */
export const GROUP_HISTORY_MAX = 65_536;
/**
 * The certified changes from a view this browser already verified (the
 * founding record for a newcomer, its stored head for a returning member)
 * to a head a peer named. Each page must extend the head reached so far, so
 * a history that forks from the base is never read; a head that precedes
 * the base, or differs from it at the same height, is refused at once.
 */
export class HistorySuffix {
  readonly certificates: RollingCertificate[] = [];
  private reader?: Awaited<ReturnType<typeof beginRollingCertificate>>;
  private offset = 0;
  view: RollingView;
  constructor(
    readonly base: RollingView,
    readonly target: string,
    readonly targetEpoch: number,
  ) {
    if (
      !Number.isSafeInteger(targetEpoch) ||
      targetEpoch < base.epoch ||
      targetEpoch - base.epoch > GROUP_HISTORY_MAX ||
      (targetEpoch === base.epoch && target !== base.head) ||
      !isRollingDigest(target)
    )
      throw Error("Invalid room history cursor.");
    this.view = base;
  }
  get complete() {
    return (
      this.view.head === this.target && this.view.epoch === this.targetEpoch
    );
  }
  request(): DynamicFrame {
    return {
      kind: "history-request",
      head: this.view.head,
      epoch: this.view.epoch,
      offset: this.offset,
      goal: this.target,
    };
  }
  async accept(frame: DynamicFrame) {
    if (
      frame.head !== this.view.head ||
      frame.epoch !== this.view.epoch ||
      frame.goal !== this.target ||
      frame.offset !== this.offset ||
      !Array.isArray(frame.votes) ||
      !frame.votes.length ||
      frame.votes.length > GROUP_VOTES_PER_PAGE ||
      this.offset + frame.votes.length > this.view.members.length ||
      typeof frame.last !== "boolean" ||
      this.view.epoch >= this.targetEpoch
    )
      throw Error("Invalid group history page.");
    this.reader ??= await beginRollingCertificate(
      this.view,
      frame.proposal,
      frame.delegation,
    );
    for (const vote of frame.votes) await this.reader.addVote(vote);
    this.offset += frame.votes.length;
    if (frame.last) {
      const { certificate, view } = await this.reader.finish();
      this.view = view;
      this.certificates.push(certificate);
      this.reader = undefined;
      this.offset = 0;
      if (view.epoch === this.targetEpoch && !this.complete)
        throw Error("Room history does not reach the pinned head.");
    }
  }
}
