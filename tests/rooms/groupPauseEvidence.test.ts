import "./support/environment";
import { afterEach, describe, expect, setSystemTime, test } from "bun:test";
import { group } from "./support/rollingGroup";
import {
  GroupLossChecks,
  PAUSE_AFTER_RESTORE_MS,
  PauseLimiter,
  pauseGrounds,
  type ProbeOutcome,
} from "../../src/rooms/dynamicGroupFailure";
import {
  signRollingAlive,
  signRollingDisconnect,
  ROLLING_PROBE_GRACE_MS,
  type RollingProbe,
  type RollingView,
} from "../../src/rooms/rollingGroupMembership";
import type { DynamicFrame } from "../../src/rooms/dynamicGroupLink";

afterEach(() => setSystemTime());

async function setup(count = 5) {
  const g = await group(count, true);
  const [host, voter, neighbour, , target] = g.devices;
  let current: RollingView | undefined = g.view;
  const sent: [string, DynamicFrame][] = [];
  const online = new Set([host.card.identity, neighbour.card.identity]);
  let witnesses = [neighbour.card.identity];
  const checks = new GroupLossChecks({
    signer: voter.signer,
    current: () => current,
    online: (id) => online.has(id),
    lossTime: () => undefined,
    observedLoss: () => false,
    witnesses: () => witnesses,
    send: async (id, f) => {
      sent.push([id, f]);
    },
  });
  return {
    ...g,
    host,
    voter,
    neighbour,
    target,
    checks,
    sent,
    online,
    setWitnesses: (ids: string[]) => (witnesses = ids),
    setView: (v?: RollingView) => (current = v),
  };
}
const until = async (check: () => boolean) => {
  for (let i = 0; i < 200 && !check(); i++)
    await new Promise((r) => setTimeout(r, 10));
  expect(check()).toBe(true);
};

describe("liveness probes before a pause", () => {
  test("probes that cannot run or finish are inconclusive, never unanswered", async () => {
    const s = await setup();
    const targetId = s.target.card.identity;
    // The coordinator as target.
    expect(await s.checks.probe(s.view, s.host.card.identity)).toEqual({
      status: "inconclusive",
    });
    // No neighbour to ask.
    s.setWitnesses([]);
    expect(await s.checks.probe(s.view, targetId)).toEqual({
      status: "inconclusive",
    });
    // The head changed during the round.
    s.setWitnesses([s.neighbour.card.identity]);
    const changing = s.checks.probe(s.view, targetId);
    await until(() => s.sent.length > 0);
    s.setView(undefined);
    s.checks.reset();
    expect(await changing).toEqual({ status: "inconclusive" });
    // A group under four cannot sign a challenge.
    const small = await setup(3);
    small.online.delete(small.devices[2].card.identity);
    small.setWitnesses([small.host.card.identity]);
    expect(
      await small.checks.probe(small.view, small.devices[2].card.identity),
    ).toEqual({ status: "inconclusive" });
  });

  test("a complete round without an answer is unanswered; a signed answer is answered", async () => {
    const s = await setup();
    const targetId = s.target.card.identity;
    const silent = await s.checks.probe(s.view, targetId);
    expect(silent.status).toBe("unanswered");
    const answering = s.checks.probe(s.view, targetId);
    await until(() => s.sent.length > 2);
    const probe = (s.sent.at(-1)![1] as unknown as { probe: RollingProbe })
      .probe;
    await s.checks.receive(s.neighbour.card.identity, {
      kind: "probe-alive",
      nonce: probe.nonce,
      voter: probe.from,
      target: probe.target,
      answer: await signRollingAlive(s.view, s.target.signer, probe),
    });
    expect(await answering).toEqual({ status: "answered" });
  }, 15000);

  test("a probe for another target waits its turn instead of being refused", async () => {
    const s = await setup();
    const first = s.target.card.identity,
      second = s.devices[3].card.identity;
    const a = s.checks.probe(s.view, first),
      b = s.checks.probe(s.view, second),
      again = s.checks.probe(s.view, first);
    expect(again).toBe(a);
    const [ra, rb] = await Promise.all([a, b]);
    expect(ra.status).toBe("unanswered");
    expect(rb.status).toBe("unanswered");
    const targets = s.sent.map(
      ([, f]) => (f as unknown as { probe: RollingProbe }).probe.target,
    );
    // The second round started only after the first one ended.
    expect(targets[0]).toBe(first);
    expect(targets.at(-1)).toBe(second);
    expect(targets.indexOf(second)).toBeGreaterThan(targets.lastIndexOf(first));
  }, 15000);
});

describe("grounds to pause a seat", () => {
  test("an inconclusive or unanswered probe alone never leads to a pause", async () => {
    const departed = "a".repeat(64);
    for (const probe of [
      { status: "inconclusive" },
      { status: "unanswered" },
    ] as ProbeOutcome[])
      expect(
        pauseGrounds({ departed, reachable: false, ownLoss: false, probe }),
      ).toBeUndefined();
  });

  test("only an observed disconnect pauses, and a live member is never paused", async () => {
    const { view, devices } = await group(5, true);
    const [host, , , , target] = devices,
      departed = target.card.identity;
    const lostAt = Date.now();
    setSystemTime(lostAt + ROLLING_PROBE_GRACE_MS);
    const observation = await signRollingDisconnect(
      view,
      host.signer,
      departed,
      lostAt,
    );
    expect(pauseGrounds({ departed, reachable: false, ownLoss: true })).toEqual(
      { disconnectedMember: departed },
    );
    expect(
      pauseGrounds({
        departed,
        reachable: false,
        ownLoss: false,
        observation,
        probe: { status: "inconclusive" },
      }),
    ).toEqual({ observedDisconnect: observation });
    expect(
      pauseGrounds({
        departed,
        reachable: false,
        ownLoss: true,
        observation,
        probe: { status: "answered" },
      }),
    ).toBeUndefined();
    expect(
      pauseGrounds({ departed, reachable: true, ownLoss: true, observation }),
    ).toBeUndefined();
    expect(
      pauseGrounds({
        departed: devices[1].card.identity,
        reachable: false,
        ownLoss: false,
        observation,
      }),
    ).toBeUndefined();
  });

  test("pause rounds are rate-limited: one per head, none soon after a restore", () => {
    const limiter = new PauseLimiter(),
      id = "b".repeat(64),
      now = 1_000_000;
    expect(limiter.start(id, "head-1", now)).toBe(true);
    expect(limiter.start(id, "head-1", now + 1)).toBe(false);
    expect(limiter.start(id, "head-2", now + 2)).toBe(true);
    limiter.restored(id, now + 10);
    expect(limiter.quiet(id, now + 10)).toBe(PAUSE_AFTER_RESTORE_MS);
    expect(
      limiter.start(id, "head-3", now + 10 + PAUSE_AFTER_RESTORE_MS - 1),
    ).toBe(false);
    expect(limiter.start(id, "head-3", now + 10 + PAUSE_AFTER_RESTORE_MS)).toBe(
      true,
    );
    expect(limiter.start("c".repeat(64), "head-3", now)).toBe(true);
  });
});
