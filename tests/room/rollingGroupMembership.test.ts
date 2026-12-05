import "./support/environment";
import { describe, expect, setSystemTime, test } from "bun:test";
import {
  voteCheckpoint,
  restoreVoteCheckpoint,
} from "../../src/room/rollingGroupContext";
import { HistorySuffix, historyPage } from "../../src/room/dynamicGroupHistory";
import { GROUP_VOTES_PER_PAGE } from "../../src/room/dynamicGroupWire";
import {
  admission,
  group,
  member,
  randomHex,
  register,
  type Device,
} from "./support/rollingGroup";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingGenesis,
  createRollingVoter,
  proveRollingJoin,
  rollingHandoff,
  rollingInvitation,
  observeRollingView,
  rollingDeparture,
  rollingProposalId,
  rollingDisplayName,
  rollingMember,
  verifyRollingChain,
  verifyRollingProposal,
  verifyRollingVote,
  ROLLING_GRANT_MS,
  beginRollingCertificate,
  verifyRollingGenesis,
  signRollingStandby,
  verifyRollingStandby,
  signRollingLeave,
  verifyRollingLeave,
  rollingStartAt,
  rollingStateDigest,
  verifyRollingStart,
  type RollingStart,
  type RollingView,
  type RollingProposal,
} from "../../src/room/rollingGroupMembership";
import { rollingBytes } from "../../src/room/rollingGroupKeys";

const vote = (d: Device, view: RollingView, p: RollingProposal) =>
  d.voter.vote(view, p, { hostDisconnected: true });

describe("room-scoped membership certificates", () => {
  test("a restored voter retains its locked choice at the certified head", async () => {
    const { view, devices } = await group(3);
    const voter = devices[1],
      proposal = await rollingHandoff(view, voter.card.identity);
    const signed = await vote(voter, view, proposal);
    const saved = voteCheckpoint(voter.signer, view)!;
    expect(saved.proposal).toBe(signed.proposal);
    expect(() =>
      restoreVoteCheckpoint(voter.signer, view, {
        ...saved,
        parent: randomHex(64),
      }),
    ).toThrow("saved membership vote");
    expect(() =>
      restoreVoteCheckpoint(voter.signer, view, {
        ...saved,
        proposal: randomHex(64),
      }),
    ).toThrow("Conflicting");
    restoreVoteCheckpoint(voter.signer, view, structuredClone(saved));
    expect((await vote(voter, view, proposal)).proposal).toBe(signed.proposal);
    await expect(
      vote(voter, view, await rollingHandoff(view, devices[2].card.identity)),
    ).rejects.toThrow();
  });
  test("native signatures use the room SDK key, with a pinned genesis and immutable verified roster", async () => {
    const { host, chain, view } = await group(1);
    expect(
      await verifyRollingChain(
        JSON.parse(JSON.stringify(chain)),
        view.anchor,
        view.head,
      ),
    ).toEqual(view);
    await expect(verifyRollingChain(chain, randomHex(64))).rejects.toThrow(
      "founding",
    );
    await expect(
      verifyRollingChain(chain, view.anchor, randomHex(64)),
    ).rejects.toThrow("epoch");
    const other = await member("Other");
    await expect(
      verifyRollingChain({
        ...chain,
        genesis: { ...chain.genesis, founder: other.card },
      }),
    ).rejects.toThrow("signature");
    await expect(
      createRollingGenesis(randomHex(16), host.card, host.signer),
    ).rejects.toThrow("fresh");
    await expect(
      authorizeRollingJoin({ ...view }, other.card, host.signer),
    ).rejects.toThrow("Verify");
    expect(Object.isFrozen(view.members)).toBe(true);
    expect(Object.isFrozen(view.members[0])).toBe(true);
    expect(rollingDisplayName("  e\u0301  ")).toBe("é");
    expect(() => rollingMember({ ...host.card, name: "A\u202eB" })).toThrow();
    expect(() =>
      rollingMember({ ...host.card, unverifiedBadge: true }),
    ).toThrow();
  });

  test("a valid v5 founder signature cannot open a v6 room with the same keys and contacts", async () => {
    const { host, chain, view } = await group(1);
    const oldFounder = new TextEncoder().encode(
      JSON.stringify([
        "p2party/rolling-membership/v5",
        "founder",
        view.roomId,
        [host.card.identity, host.card.fingerprint, host.card.name ?? ""],
      ]),
    );
    const signature = await host.signer.sign(oldFounder);
    await expect(
      verifyRollingGenesis({ ...chain.genesis, signature }, view.anchor),
    ).rejects.toThrow("signature");
  });

  test("host grant and proof bind exact candidate, pin, nonce, room and predecessor; candidates never vote in the old majority", async () => {
    const { host, chain, view } = await group(1),
      guest = await member("Guest"),
      outsider = await member("Outsider");
    const grant = await authorizeRollingJoin(view, guest.card, host.signer);
    await expect(
      authorizeRollingJoin(view, guest.card, outsider.signer),
    ).rejects.toThrow("coordinator");
    await expect(
      proveRollingJoin(view, grant, outsider.signer),
    ).rejects.toThrow("candidate");
    for (const tampered of [
      {
        ...grant,
        member: { ...guest.card, fingerprint: outsider.card.fingerprint },
      },
      { ...grant, nonce: randomHex(16) },
      { ...grant, expiresAt: grant.expiresAt - 1 },
      { ...grant, roomId: randomHex(16) },
      { ...grant, parent: randomHex(64) },
    ])
      await expect(
        proveRollingJoin(view, tampered, guest.signer),
      ).rejects.toThrow();
    const p = await proveRollingJoin(view, grant, guest.signer);
    if (p.type !== "add") throw Error();
    await expect(
      verifyRollingProposal(view, { ...p, proof: grant.signature }),
    ).rejects.toThrow("signature");
    await expect(guest.voter.vote(view, p)).rejects.toThrow("previous");
    const v = await host.voter.vote(view, p);
    await expect(
      verifyRollingVote(view, p, { ...v, at: v.at + 1 }),
    ).rejects.toThrow("signature");
    const cert = await certifyRollingChange(view, p, [v]),
      joined = await applyRollingCertificate(view, cert);
    expect(joined.members).toHaveLength(2);
    expect(
      await verifyRollingChain(
        { ...chain, certificates: [cert] },
        view.anchor,
        joined.head,
      ),
    ).toEqual(joined);
    await expect(applyRollingCertificate(joined, cert)).rejects.toThrow(
      "current",
    );
    await expect(proveRollingJoin(joined, grant, guest.signer)).rejects.toThrow(
      "current",
    );
    await expect(
      verifyRollingVote(view, p, { ...v, voter: outsider.card.identity }),
    ).rejects.toThrow("previous");
  });

  test("quorums count distinct old identities; alternative valid vote subsets yield a single canonical head", async () => {
    const {
        devices: [h, a, b],
        view,
      } = await group(3),
      candidate = await member("New");
    const p = await admission(view, h, candidate);
    const [vh, va, vb] = await Promise.all(
      [h, a, b].map((d) => d.voter.vote(view, p)),
    );
    await expect(certifyRollingChange(view, p, [vh])).rejects.toThrow(
      "majorities",
    );
    await expect(certifyRollingChange(view, p, [vh, vh])).rejects.toThrow(
      "duplicated",
    );
    await expect(certifyRollingChange(view, p, [va, vb])).rejects.toThrow(
      "coordinator",
    );
    await expect(
      certifyRollingChange(view, p, [
        vh,
        { ...va, signature: "00".repeat(64) },
      ]),
    ).rejects.toThrow("signature");
    const left = await applyRollingCertificate(
      view,
      await certifyRollingChange(view, p, [vh, va]),
    );
    const right = await applyRollingCertificate(
      view,
      await certifyRollingChange(view, p, [vb, vh]),
    );
    expect(left).toEqual(right);
    expect(left.head).toBe(await rollingProposalId(p));
  });

  test("racing proposals lock a signer once; an unsuccessful split leaves both changes uncertified", async () => {
    const {
      devices: [h, a, b, c],
      view,
    } = await group(4);
    const [p, q] = await Promise.all(
      [member("One"), member("Two")].map(async (d) =>
        admission(view, h, await d),
      ),
    );
    const raced = await Promise.allSettled(
      [p, q].map((choice) => createRollingVoter(h.signer).vote(view, choice)),
    );
    const selected = raced[0].status === "fulfilled" ? p : q,
      other = selected === p ? q : p;
    expect(
      raced.filter((result) => result.status === "fulfilled"),
    ).toHaveLength(1);
    const saved = await h.voter.vote(view, selected);
    expect(await createRollingVoter(h.signer).vote(view, selected)).toEqual(
      saved,
    );
    const [va, vb, vc] = await Promise.all([
      a.voter.vote(view, selected),
      b.voter.vote(view, other),
      c.voter.vote(view, other),
    ]);
    await expect(
      certifyRollingChange(view, selected, [saved, va]),
    ).rejects.toThrow("majorities");
    await expect(certifyRollingChange(view, other, [vb, vc])).rejects.toThrow(
      "majorities",
    );
    await expect(a.voter.vote(view, other)).rejects.toThrow("already voted");
    await expect(b.voter.vote(view, selected)).rejects.toThrow("already voted");
  });

  test("a disconnected host is removed only by both majorities including the nominated successor", async () => {
    const { devices, host, view, chain } = await group(5),
      candidate = await member("Next");
    const stale = await admission(view, host, candidate);
    const p = await rollingHandoff(view);
    if (p.type !== "handoff") throw Error();
    const next = devices.find((d) => d.card.identity === p.successor)!;
    const rest = devices.filter((d) => d !== host && d !== next);
    expect(p.successor).toBe(
      devices
        .slice(1)
        .map((d) => d.card.identity)
        .sort()[0],
    );
    await expect(next.voter.vote(view, p)).rejects.toThrow("disconnect");
    await expect(vote(host, view, p)).rejects.toThrow("voluntary");
    await expect(
      vote(rest[0], view, { ...p, successor: randomHex(32) }),
    ).rejects.toThrow("current member");
    const votes = await Promise.all(rest.map((d) => vote(d, view, p)));
    await expect(certifyRollingChange(view, p, votes)).rejects.toThrow(
      "coordinator",
    );
    const designatedVote = await vote(next, view, p);
    await expect(
      certifyRollingChange(view, p, [designatedVote, votes[0]]),
    ).rejects.toThrow("majorities");
    const cert = await certifyRollingChange(view, p, [
      designatedVote,
      votes[0],
      votes[1],
    ]);
    const elected = await applyRollingCertificate(view, cert);
    expect(elected.host).toBe(next.card.identity);
    expect(elected.members).toEqual(
      view.members.filter((m) => m.identity !== host.card.identity),
    );
    await expect(verifyRollingProposal(elected, stale)).rejects.toThrow(
      "current",
    );
    await expect(
      authorizeRollingJoin(elected, candidate.card, host.signer),
    ).rejects.toThrow("coordinator");
    await expect(
      authorizeRollingJoin(elected, host.card, next.signer),
    ).rejects.toThrow("fresh");
    chain.certificates.push(cert);
    const updated = await register(
      chain,
      elected,
      devices.filter((d) => d !== host),
      candidate,
    );
    expect(updated.members).toHaveLength(5);
    expect(await verifyRollingChain(chain, view.anchor, updated.head)).toEqual(
      updated,
    );
    await expect(next.voter.vote(view, stale)).rejects.toThrow("later");
    observeRollingView(host.signer, updated);
    await expect(
      authorizeRollingJoin(view, candidate.card, host.signer),
    ).rejects.toThrow("later certified");
    expect(() => observeRollingView(host.signer, view)).toThrow(
      "later certified",
    );
  });

  test("two surviving guests can certify a three-person handoff; one isolated member cannot replace a coordinator", async () => {
    const {
      devices: [, g1, g2],
      view,
    } = await group(3);
    const p = await rollingHandoff(view);
    const [a, b] = await Promise.all([g1, g2].map((d) => vote(d, view, p)));
    await expect(certifyRollingChange(view, p, [a])).rejects.toThrow(
      "majorities",
    );
    const pair = await applyRollingCertificate(
      view,
      await certifyRollingChange(view, p, [a, b]),
    );
    expect(pair.members).toHaveLength(2);
    const fallback = await rollingHandoff(pair);
    const survivor = [g1, g2].find(
      (d) => d.card.identity === fallback.successor,
    )!;
    await expect(
      certifyRollingChange(pair, fallback, [
        await vote(survivor, pair, fallback),
      ]),
    ).rejects.toThrow("majorities");
  });

  test("a guest departure needs local observations, old and new majorities and the current coordinator", async () => {
    const {
        devices: [h, a, b, c, d],
        view,
        chain,
      } = await group(5),
      id = a.card.identity;
    const p = await rollingDeparture(view, id),
      observed = { disconnectedMember: id };
    await expect(rollingDeparture(view, h.card.identity)).rejects.toThrow(
      "non-coordinator",
    );
    await expect(rollingDeparture(view, randomHex(32))).rejects.toThrow(
      "non-coordinator",
    );
    await expect(a.voter.vote(view, p, observed)).rejects.toThrow("voluntary");
    await expect(h.voter.vote(view, p)).rejects.toThrow("disconnect");
    await expect(
      h.voter.vote(view, p, { disconnectedMember: b.card.identity }),
    ).rejects.toThrow("disconnect");
    const [vh, vb, vc, vd] = await Promise.all(
      [h, b, c, d].map((m) => m.voter.vote(view, p, observed)),
    );
    await expect(certifyRollingChange(view, p, [vh, vb])).rejects.toThrow(
      "majorities",
    );
    await expect(certifyRollingChange(view, p, [vb, vc, vd])).rejects.toThrow(
      "coordinator",
    );
    const cert = await certifyRollingChange(view, p, [vh, vb, vc]);
    const live = await applyRollingCertificate(view, cert);
    expect(live.host).toBe(h.card.identity);
    expect(live.members).toEqual(view.members.filter((m) => m.identity !== id));
    await expect(authorizeRollingJoin(live, a.card, h.signer)).rejects.toThrow(
      "fresh",
    );
    const guest = await member("Returning guest");
    await expect(
      authorizeRollingJoin(
        live,
        { ...guest.card, fingerprint: a.card.fingerprint },
        h.signer,
      ),
    ).rejects.toThrow("fresh");
    chain.certificates.push(cert);
    expect(await verifyRollingChain(chain, view.anchor, live.head)).toEqual(
      live,
    );
  });

  test("a transient signing failure keeps its choice across wrappers and can retry the identical vote", async () => {
    const { host, view } = await group(1),
      [a, b] = await Promise.all([member("One"), member("Two")]);
    const [p, q] = await Promise.all(
      [a, b].map((d) => admission(view, host, d)),
    );
    const broken = {
      identity: host.card.identity,
      sign: async () => {
        throw Error("temporary signing failure");
      },
    };
    await expect(createRollingVoter(broken).vote(view, p)).rejects.toThrow(
      "temporary",
    );
    await expect(host.voter.vote(view, q)).rejects.toThrow("already voted");
    const v = await host.voter.vote(view, p);
    expect(await verifyRollingVote(view, p, v)).toEqual(v);
  });

  test.each([-5000, 5000])(
    "a guest and voter can use the host's grant with %i ms of clock skew",
    async (offset) => {
      const { host, view } = await group(1),
        guest = await member("Guest");
      const grant = await authorizeRollingJoin(view, guest.card, host.signer);
      try {
        setSystemTime(grant.issuedAt + offset);
        const proposal = await proveRollingJoin(view, grant, guest.signer);
        const signed = await host.voter.vote(view, proposal);
        expect(signed.at).toBe(grant.issuedAt + offset);
        expect(await verifyRollingVote(view, proposal, signed)).toEqual(signed);
      } finally {
        setSystemTime();
      }
    },
  );

  test("admission accepts its bounded clock tolerance and rejects a grant outside either end", async () => {
    const { host, view } = await group(1),
      guest = await member("Guest");
    const grant = await authorizeRollingJoin(view, guest.card, host.signer);
    try {
      for (const at of [grant.issuedAt - 30_000, grant.expiresAt + 29_999]) {
        setSystemTime(at);
        const proposal = await proveRollingJoin(view, grant, guest.signer);
        expect(await verifyRollingProposal(view, proposal)).toEqual(proposal);
      }
      for (const at of [grant.issuedAt - 30_001, grant.expiresAt + 30_000]) {
        setSystemTime(at);
        await expect(
          proveRollingJoin(view, grant, guest.signer),
        ).rejects.toThrow("time window");
      }
    } finally {
      setSystemTime();
    }
  });

  test("expiry blocks new votes; a completed certificate still verifies during later catch-up", async () => {
    const { host, chain, view } = await group(1),
      guest = await member("Guest");
    const p = await admission(view, host, guest),
      v = await host.voter.vote(view, p);
    const c = await certifyRollingChange(view, p, [v]);
    expect(p.grant.expiresAt - p.grant.issuedAt).toBe(ROLLING_GRANT_MS);
    const tooLate = p.grant.expiresAt + 30_000;
    try {
      setSystemTime(tooLate);
      await expect(
        proveRollingJoin(view, p.grant, guest.signer),
      ).rejects.toThrow("time window");
      await expect(verifyRollingProposal(view, p)).rejects.toThrow(
        "time window",
      );
      await expect(host.voter.vote(view, p)).rejects.toThrow("time window");
      await expect(
        verifyRollingVote(view, p, { ...v, at: tooLate }),
      ).rejects.toThrow("time window");
      expect(
        (await verifyRollingChain({ ...chain, certificates: [c] }, view.anchor))
          .members,
      ).toHaveLength(2);
    } finally {
      setSystemTime();
    }
  });

  test("large rooms stream beyond the old roster, epoch and transcript limits without losing retirement or ancestry", async () => {
    const { host, devices, chain, view } = await group(10);
    let current = view;
    let last!: Device;
    for (let i = 0; i < 14; i++) {
      last = await member("Temporary " + i);
      current = await register(chain, current, devices, last);
      const proposal = await rollingDeparture(current, last.card.identity);
      const votes = await Promise.all(
        devices.map((d) =>
          d.voter.vote(current, proposal, {
            disconnectedMember: last.card.identity,
          }),
        ),
      );
      const cert = await certifyRollingChange(current, proposal, votes);
      chain.certificates.push(cert);
      current = await applyRollingCertificate(current, cert);
    }
    expect(view.members).toHaveLength(10);
    expect(current.epoch).toBe(37);
    expect(
      new TextEncoder().encode(JSON.stringify(chain)).length,
    ).toBeGreaterThan(48 * 1024);
    let newcomer = await verifyRollingGenesis(chain.genesis, view.anchor);
    let resumed = view;
    for (const c of chain.certificates) {
      const reader = await beginRollingCertificate(
        newcomer,
        structuredClone(c.proposal),
        c.delegation,
      );
      for (const v of c.votes) await reader.addVote(structuredClone(v));
      newcomer = (await reader.finish()).view;
      if (c.proposal.epoch > view.epoch)
        resumed = await applyRollingCertificate(resumed, structuredClone(c));
    }
    expect(newcomer).toEqual(current);
    expect(resumed).toEqual(current);
    await expect(
      authorizeRollingJoin(newcomer, last.card, host.signer),
    ).rejects.toThrow("fresh");
    await expect(
      authorizeRollingJoin(
        resumed,
        { ...last.card, identity: randomHex(32) },
        host.signer,
      ),
    ).rejects.toThrow("fresh");
  }, 15000);
  test("untrusted totals, invalid vote floods, aborted and repeated records never create a membership view", async () => {
    const { host, view, chain } = await group(1),
      guest = await member("Next");
    const proposal = await admission(view, host, guest),
      v = await host.voter.vote(view, proposal);
    const many = new Array(1_000_000);
    Object.defineProperty(many, 0, {
      get() {
        throw Error("Read a vote before checking the known roster size.");
      },
    });
    await expect(
      applyRollingCertificate(view, { proposal, votes: many }),
    ).rejects.toThrow("number of votes");
    await expect(
      verifyRollingChain({ ...chain, certificates: new Array(1_000_000) }),
    ).rejects.toThrow("Missing membership certificate");
    const reader = await beginRollingCertificate(view, proposal);
    await expect(reader.finish()).rejects.toThrow("majorities");
    for (let i = 0; i < 5; i++)
      await expect(
        reader.addVote({ ...v, voter: randomHex(32) }),
      ).rejects.toThrow("eligible");
    await expect(
      reader.addVote({ ...v, signature: "00".repeat(64) }),
    ).rejects.toThrow("signature");
    await reader.addVote(v);
    await expect(reader.addVote(v)).rejects.toThrow("duplicated");
    expect((await reader.finish()).view.members).toHaveLength(2);
    await expect(reader.addVote(v)).rejects.toThrow("before finishing");
    const abort = new AbortController(),
      interrupted = await beginRollingCertificate(
        view,
        proposal,
        undefined,
        abort.signal,
      );
    await interrupted.addVote(v);
    abort.abort();
    await expect(interrupted.finish()).rejects.toThrow();
  });

  test("a single certificate can span multiple bounded wire pages without trusting a declared total", async () => {
    const { host, devices, view, chain } = await group(
      GROUP_VOTES_PER_PAGE + 1,
    );
    const guest = await member("Joining across pages");
    const next = await register(chain, view, devices, guest);
    expect(next.host).toBe(host.card.identity);
    const suffix = new HistorySuffix(view, next.head, next.epoch);
    const first = historyPage(chain, suffix.request())!;
    expect(first.votes).toHaveLength(GROUP_VOTES_PER_PAGE);
    expect(first.last).toBe(false);
    await suffix.accept(structuredClone(first));
    expect(suffix.complete).toBe(false);
    expect(suffix.view).toBe(view);
    await expect(suffix.accept(first)).rejects.toThrow("history page");

    const last = historyPage(chain, suffix.request())!;
    expect(last.votes).toHaveLength(1);
    expect(last.last).toBe(true);
    await suffix.accept(structuredClone(last));
    expect(suffix.complete).toBe(true);
    expect(suffix.view).toEqual(next);
    expect(suffix.certificates[0].votes).toHaveLength(devices.length);
  }, 30000);
  test("a larger majority elects its reachable alternate while absent or competing candidates cannot produce a fork", async () => {
    const { view, devices, host } = await group(5),
      ranked = devices
        .filter((d) => d !== host)
        .sort((a, b) => a.card.identity.localeCompare(b.card.identity));
    const [missing, ...online] = ranked,
      next = online[0],
      choice = await rollingHandoff(view, next.card.identity);
    const votes = await Promise.all(online.map((d) => vote(d, view, choice)));
    const elected = await applyRollingCertificate(
      view,
      await certifyRollingChange(view, choice, votes),
    );
    expect(elected.host).toBe(next.card.identity);
    expect(
      elected.members.some((m) => m.identity === missing.card.identity),
    ).toBe(true);
    await expect(
      vote(next, view, await rollingHandoff(view, missing.card.identity)),
    ).rejects.toThrow("already voted");
    await expect(
      certifyRollingChange(view, await rollingHandoff(view), [
        await vote(missing, view, await rollingHandoff(view)),
      ]),
    ).rejects.toThrow("majorities");
    const removeMissing = await rollingDeparture(
      elected,
      missing.card.identity,
    );
    const removalVotes = await Promise.all(
      online.map((d) =>
        d.voter.vote(elected, removeMissing, {
          disconnectedMember: missing.card.identity,
        }),
      ),
    );
    expect(
      (
        await applyRollingCertificate(
          elected,
          await certifyRollingChange(elected, removeMissing, removalVotes),
        )
      ).members,
    ).toHaveLength(3);
  });
  for (const departingSeat of ["host", "standby"])
    test(
      "a planned departure of the " +
        departingSeat +
        " at two certifies exactly one survivor",
      async () => {
        const {
            view,
            devices: [h, s],
          } = await group(2),
          who = departingSeat === "host" ? h : s,
          other = who === h ? s : h;
        const leave = await signRollingLeave(view, who.signer);
        expect(await verifyRollingLeave(view, structuredClone(leave))).toEqual(
          leave,
        );
        const otherVote = await other.voter.vote(view, leave.proposal, {
          signedLeave: leave,
        });
        await expect(
          certifyRollingChange(view, leave.proposal, [otherVote]),
        ).rejects.toThrow("majorities");
        const cert = await certifyRollingChange(view, leave.proposal, [
          otherVote,
          leave.vote,
        ]);
        const lone = await applyRollingCertificate(view, cert);
        expect(lone.members).toEqual([other.card]);
        expect(lone.host).toBe(other.card.identity);
        const next = await member("Late"),
          add = await admission(lone, other, next),
          newVote = await other.voter.vote(lone, add);
        expect(
          (
            await applyRollingCertificate(
              lone,
              await certifyRollingChange(lone, add, [newVote]),
            )
          ).members,
        ).toHaveLength(2);
      },
    );
  test("only the sole standby can exercise the exact delegated pair handoff, even while the old host is alive", async () => {
    const {
        view,
        chain,
        devices: [h, s],
      } = await group(2),
      guest = await member("Unexpected"),
      unrelated = await group(2);
    const grant = await signRollingStandby(view, h.signer),
      p = await rollingHandoff(view, s.card.identity);
    expect(await verifyRollingStandby(view, structuredClone(grant))).toEqual(
      grant,
    );
    await expect(signRollingStandby(view, s.signer)).rejects.toThrow(
      "coordinator",
    );
    await expect(
      verifyRollingStandby(view, { ...grant, to: h.card.identity }),
    ).rejects.toThrow();
    await expect(
      verifyRollingStandby(view, { ...grant, signature: "00".repeat(64) }),
    ).rejects.toThrow("signature");
    await expect(verifyRollingStandby(unrelated.view, grant)).rejects.toThrow(
      "room or epoch",
    );
    const add = await admission(view, h, guest),
      hostAdd = await h.voter.vote(view, add);
    const sVote = await vote(s, view, p);
    await expect(certifyRollingChange(view, p, [sVote])).rejects.toThrow(
      "majorities",
    );
    await expect(
      certifyRollingChange(view, add, [hostAdd], grant),
    ).rejects.toThrow("only authorizes");
    await expect(certifyRollingChange(view, p, [], grant)).rejects.toThrow(
      "number of votes",
    );
    const cert = await certifyRollingChange(view, p, [sVote], grant);
    const successor = await applyRollingCertificate(view, cert);
    expect(successor.host).toBe(s.card.identity);
    expect(successor.members).toHaveLength(1);
    expect(
      await verifyRollingChain(
        {
          ...chain,
          certificates: [...chain.certificates, structuredClone(cert)],
        },
        view.anchor,
      ),
    ).toEqual(successor);
    await expect(s.voter.vote(view, add)).rejects.toThrow("already voted");
    await expect(signRollingLeave(view, s.signer)).rejects.toThrow(
      "already voted",
    );
    await expect(verifyRollingStandby(successor, grant)).rejects.toThrow(
      "room or epoch",
    );
    const mirror = await rollingDeparture(view, s.card.identity);
    await expect(
      certifyRollingChange(view, mirror, [hostAdd], grant),
    ).rejects.toThrow("only authorizes");
  });
  test("an ordinary addition or explicit standby removal already endorsed by the standby prevents delegated takeover", async () => {
    for (const action of ["addition", "standby withdrawal"]) {
      const {
          view,
          devices: [h, s],
        } = await group(2),
        grant = await signRollingStandby(view, h.signer),
        p = await rollingHandoff(view);
      if (action === "addition") {
        const newMember = await member("New"),
          add = await admission(view, h, newMember),
          oldVotes = await Promise.all(
            [h, s].map((m) => m.voter.vote(view, add)),
          );
        const expanded = await applyRollingCertificate(
          view,
          await certifyRollingChange(view, add, oldVotes),
        );
        expect(expanded.members.length).toBe(3);
        await expect(signRollingStandby(expanded, h.signer)).rejects.toThrow(
          "two-person",
        );
        await expect(verifyRollingStandby(expanded, grant)).rejects.toThrow(
          "epoch",
        );
      } else {
        const leave = await signRollingLeave(view, s.signer),
          hostVote = await h.voter.vote(view, leave.proposal, {
            signedLeave: leave,
          });
        const onlyH = await applyRollingCertificate(
          view,
          await certifyRollingChange(view, leave.proposal, [
            leave.vote,
            hostVote,
          ]),
        );
        expect(onlyH.host).toBe(h.card.identity);
      }
      await expect(vote(s, view, p)).rejects.toThrow("already voted");
    }
  });
  test("a raced admission and two-person delegated election cannot both receive the standby's indispensable vote", async () => {
    const {
        view,
        devices: [h, s],
      } = await group(2),
      guest = await member("New");
    const [standby, add] = await Promise.all([
      signRollingStandby(view, h.signer),
      admission(view, h, guest),
    ]);
    const p = await rollingHandoff(view),
      hostVote = await h.voter.vote(view, add);
    const [first, second] = await Promise.allSettled([
      s.voter.vote(view, add),
      vote(s, view, p),
    ]);
    expect(
      [first, second].filter((r) => r.status === "fulfilled"),
    ).toHaveLength(1);
    if (first.status === "fulfilled")
      expect(
        (await certifyRollingChange(view, add, [hostVote, first.value]))
          .proposal.type,
      ).toBe("add");
    if (second.status === "fulfilled")
      expect(
        (await certifyRollingChange(view, p, [second.value], standby)).proposal
          .type,
      ).toBe("handoff");
  });
});

test("a blind invitation keeps its original checkpoint across host succession and closes on admission or certified cancellation", async () => {
  for (const cancel of [true, false]) {
    const { view, devices, chain } = await group(3);
    const ticket = randomHex(64),
      proposal = await rollingInvitation(view, ticket);
    const votes = await Promise.all(
      devices.map((d) => vote(d, view, proposal)),
    );
    await expect(
      certifyRollingChange(view, proposal, [votes[0]]),
    ).rejects.toThrow();
    await expect(
      certifyRollingChange(view, proposal, votes.slice(1)),
    ).rejects.toThrow();
    const issued = await certifyRollingChange(view, proposal, votes);
    chain.certificates.push(issued);
    const active = await applyRollingCertificate(view, issued);
    expect(active.members).toEqual(view.members);
    expect(active.invitationParent).toBe(view.head);
    const survivors = devices.slice(1),
      handoff = await rollingHandoff(active, survivors[0].card.identity);
    const ballots = await Promise.all(
      survivors.map((d) => vote(d, active, handoff)),
    );
    const moved = await certifyRollingChange(active, handoff, ballots);
    chain.certificates.push(moved);
    const next = await applyRollingCertificate(active, moved);
    expect(next.invitation).toBe(ticket);
    expect(next.invitationParent).toBe(view.head);
    if (cancel) {
      const revoke = await rollingInvitation(next, null);
      const revocation = await certifyRollingChange(
        next,
        revoke,
        await Promise.all(survivors.map((d) => vote(d, next, revoke))),
      );
      chain.certificates.push(revocation);
    } else await register(chain, next, survivors, await member("Later guest"));
    expect((await verifyRollingChain(chain)).invitation).toBeUndefined();
    await expect(applyRollingCertificate(next, issued)).rejects.toThrow();
  }
});

test("a reusable link survives admissions and requires a certified revocation", async () => {
  const { view, chain, devices } = await group(2),
    ticket = randomHex(64);
  const issue = await rollingInvitation(view, ticket, true);
  const signed = await Promise.all(devices.map((d) => vote(d, view, issue)));
  await expect(
    certifyRollingChange(view, await rollingInvitation(view, ticket), signed),
  ).rejects.toThrow();
  const issued = await certifyRollingChange(view, issue, signed);
  chain.certificates.push(issued);
  let current = await applyRollingCertificate(view, issued);
  for (const name of ["First", "Second"]) {
    const guest = await member(name);
    current = await register(chain, current, devices, guest);
    devices.push(guest);
    expect(current.invitation).toEqual(ticket);
    expect(current.invitationParent).toEqual(view.head);
  }
  expect((await verifyRollingChain(chain)).reusableInvitation).toBe(true);
  const revoke = await rollingInvitation(current, null);
  const certificate = await certifyRollingChange(
    current,
    revoke,
    await Promise.all(devices.map((d) => vote(d, current, revoke))),
  );
  expect(
    (await applyRollingCertificate(current, certificate)).invitation,
  ).toBeUndefined();
});

test("a certified disconnect keeps the seat, pauses its vote, and only its owner can return", async () => {
  const {
    view,
    chain,
    devices: [founder, successor],
  } = await group(2);
  const grant = await signRollingStandby(view, founder.signer, true);
  const oldGrant = await signRollingStandby(view, founder.signer);
  const transfer = await rollingHandoff(view, successor.card.identity, true);
  const ballot = await vote(successor, view, transfer);
  await expect(
    certifyRollingChange(view, transfer, [ballot], oldGrant),
  ).rejects.toThrow();
  await expect(
    verifyRollingStandby(view, { ...oldGrant, retain: true }),
  ).rejects.toThrow();
  await expect(
    certifyRollingChange(
      view,
      await rollingHandoff(view, successor.card.identity),
      [ballot],
      grant,
    ),
  ).rejects.toThrow();
  const certificate = await certifyRollingChange(
    view,
    transfer,
    [ballot],
    grant,
  );
  chain.certificates.push(certificate);
  const current = await applyRollingCertificate(view, certificate);
  expect(current.paused).toEqual([founder.card]);
  const newcomer = await member("Later guest");
  const expanded = await register(chain, current, [successor], newcomer);
  expect(expanded.paused).toEqual([founder.card]);
  await expect(
    authorizeRollingJoin(
      expanded,
      { ...newcomer.card, identity: founder.card.identity },
      successor.signer,
    ),
  ).rejects.toThrow();
  const restored = await register(
    chain,
    expanded,
    [successor, newcomer],
    founder,
  );
  expect(restored.paused).toBeUndefined();
  expect(restored.members).toContainEqual(founder.card);
  expect(await verifyRollingChain(chain, view.anchor)).toEqual(restored);
});

test("a retained-seat room requires the departing identity's own vote for permanent retirement", async () => {
  const {
    chain,
    view,
    devices: [a, b, c],
  } = await group(3, true);
  const { retainSeats, ...stripped } = chain.genesis;
  expect(retainSeats).toBe(true);
  await expect(verifyRollingGenesis(stripped)).rejects.toThrow();
  const proposal = await rollingHandoff(view, b.card.identity);
  const votes = await Promise.all([
    vote(b, view, proposal),
    vote(c, view, proposal),
  ]);
  await expect(certifyRollingChange(view, proposal, votes)).rejects.toThrow(
    "reserved Leave vote",
  );
  const notice = await signRollingLeave(view, a.signer, b.card.identity);
  const cert = await certifyRollingChange(view, proposal, [
    ...votes,
    notice.vote,
  ]);
  const after = await applyRollingCertificate(view, cert);
  expect(after.paused).toBeUndefined();
  await expect(authorizeRollingJoin(after, a.card, b.signer)).rejects.toThrow();
});

describe("every certified change commits to the room state it makes", () => {
  /** Votes of `devices` for a proposal, signed as it stands, right or wrong. */
  const signedVotes = async (devices: Device[], p: RollingProposal) => {
    const proposal = await rollingProposalId(p);
    return Promise.all(
      devices.map(async (d) => {
        const at = Date.now();
        return {
          voter: d.card.identity,
          proposal,
          at,
          signature: await d.signer.sign(
            rollingBytes("vote", [proposal, d.card.identity, at]),
          ),
        };
      }),
    );
  };

  test("the recorded digest is the digest of the state the change makes", async () => {
    const { devices, view, chain } = await group(3, true);
    const last = chain.certificates.at(-1)!.proposal;
    expect(last.state).toBe(await rollingStateDigest(view));
    // Every kind of change records it.
    const [host, a, b] = devices;
    const changes = [
      await rollingInvitation(view, randomHex(64)),
      await rollingDeparture(view, a.card.identity, true),
      await rollingHandoff(view, b.card.identity, true),
      await admission(view, host, await member("Fourth")),
    ];
    for (const p of changes) {
      expect(p.state).toMatch(/^[0-9a-f]{128}$/u);
      expect(p.state).not.toBe(last.state);
    }
    expect(new Set(changes.map((p) => p.state)).size).toBe(changes.length);
    // The head binds the change and the state: another state, another head.
    const [invitation] = changes;
    expect(
      await rollingProposalId({ ...invitation, state: changes[1].state }),
    ).not.toBe(await rollingProposalId(invitation));
  });

  test("a voter refuses a change that records another state than it makes", async () => {
    const { devices, view } = await group(3);
    const [host, a, b] = devices;
    const honest = await rollingInvitation(view, randomHex(64));
    // The state of another change at the same position, and a made-up one.
    const other = await rollingDeparture(view, a.card.identity, true);
    for (const state of [other.state, randomHex(64)]) {
      const wrong = { ...honest, state };
      for (const device of [host, a, b])
        await expect(device.voter.vote(view, wrong)).rejects.toThrow(
          "another room state",
        );
      await expect(verifyRollingProposal(view, wrong)).rejects.toThrow(
        "another room state",
      );
    }
    // A change with no state at all is not a proposal.
    const { state: _, ...bare } = honest;
    await expect(host.voter.vote(view, bare as never)).rejects.toThrow(
      "records the room state",
    );
    // The honest one still gets its votes: nobody was locked by a refusal.
    for (const device of [host, a, b]) await device.voter.vote(view, honest);
  });

  test("a verifier refuses a certificate whose state is not the one its change makes, whoever signed it", async () => {
    const { devices, view, chain } = await group(3);
    const honest = await rollingInvitation(view, randomHex(64));
    // Every member signs a head that commits to a state the change does
    // not make: a majority cannot certify a false state to a verifier.
    const wrong = { ...honest, state: randomHex(64) };
    const votes = await signedVotes(devices, wrong);
    await expect(certifyRollingChange(view, wrong, votes)).rejects.toThrow(
      "another room state",
    );
    await expect(
      applyRollingCertificate(view, { proposal: wrong, votes }),
    ).rejects.toThrow("another room state");
    await expect(beginRollingCertificate(view, wrong)).rejects.toThrow(
      "another room state",
    );
    await expect(
      verifyRollingChain({
        ...chain,
        certificates: [...chain.certificates, { proposal: wrong, votes }],
      }),
    ).rejects.toThrow("another room state");
    // The same votes do not certify the honest change either: they signed
    // another head.
    await expect(certifyRollingChange(view, honest, votes)).rejects.toThrow(
      "different change",
    );
    // An honest certificate whose recorded state is altered afterwards.
    const certificate = await certifyRollingChange(
      view,
      honest,
      await signedVotes(devices, honest),
    );
    await expect(
      applyRollingCertificate(view, {
        ...certificate,
        proposal: { ...honest, state: wrong.state },
      }),
    ).rejects.toThrow("another room state");
    expect((await applyRollingCertificate(view, certificate)).invitation).toBe(
      honest.ticket!,
    );
  });

  test("a verifier can start at any head: the state it is shown must be the one the head commits to", async () => {
    const { devices, chain, view: joined } = await group(4, true);
    const [host, a, b, c] = devices;
    let view = joined;
    const certify = async (
      p: RollingProposal,
      voters: Device[],
      options?: Parameters<Device["voter"]["vote"]>[2],
    ) => {
      const certificate = await certifyRollingChange(view, p, [
        // A member that leaves for good votes for its own departure.
        ...(options?.signedLeave ? [options.signedLeave.vote] : []),
        ...(await Promise.all(
          voters.map((d) => d.voter.vote(view, p, options)),
        )),
      ]);
      chain.certificates.push(certificate);
      view = await applyRollingCertificate(view, certificate);
    };
    // A seat paused, a member gone for good, an invitation: all of it is
    // state a later verifier needs.
    await certify(
      await rollingDeparture(view, a.card.identity, true),
      [host, b, c],
      { disconnectedMember: a.card.identity },
    );
    const leave = await signRollingLeave(view, b.signer);
    await certify(leave.proposal, [host, c], { signedLeave: leave });
    await certify(await rollingInvitation(view, randomHex(64), true), [
      host,
      c,
    ]);
    const middle = view;
    await certify(await rollingInvitation(view, null), [host, c]);
    await certify(await rollingInvitation(view, randomHex(64)), [host, c]);
    const from = (await rollingStartAt(chain, middle.head))!;
    expect(from.genesis).toBeUndefined();
    const start = from.start!;
    const started = await verifyRollingStart(start, middle.anchor, middle.head);
    expect(started).toEqual(middle);
    expect(await rollingStateDigest(started)).toBe(
      await rollingStateDigest(middle),
    );
    // What the room forbids stays forbidden for a verifier that started
    // there: the retired member's identity and certificate never return.
    await expect(
      authorizeRollingJoin(started, b.card, host.signer),
    ).rejects.toThrow("fresh identity");
    // And the paused seat is still its owner's.
    expect(started.paused?.map((m) => m.identity)).toEqual([a.card.identity]);
    // The changes after it verify from there, as they do from the genesis.
    let replayed = started;
    for (const certificate of chain.certificates.slice(from.index))
      replayed = await applyRollingCertificate(replayed, certificate);
    expect(replayed.head).toBe(view.head);

    const altered = (change: (state: unknown[]) => void): RollingStart => {
      const copy = structuredClone(start);
      change(copy.state);
      return copy;
    };
    const refused = (value: unknown, head = middle.head) =>
      expect(verifyRollingStart(value, middle.anchor, head)).rejects.toThrow();
    // A member added, removed or given another certificate; another
    // coordinator; a retired identity forgotten; a seat un-paused.
    const outsider = await member("Outsider");
    await refused(
      altered((state) =>
        (state[4] as unknown[]).push([
          outsider.card.identity,
          outsider.card.fingerprint,
          "",
        ]),
      ),
    );
    await refused(altered((state) => (state[4] as unknown[]).pop()));
    await refused(
      altered(
        (state) => ((state[4] as string[][])[0][1] = outsider.card.fingerprint),
      ),
    );
    await refused(altered((state) => (state[3] = c.card.identity)));
    await refused(altered((state) => (state[13] = [])));
    await refused(altered((state) => (state[5] = [])));
    // The state of another head of the same room, under either head.
    const earlier = (await rollingStartAt(chain, joined.head))!.start!;
    await refused(earlier);
    await refused({ change: start.change, state: earlier.state });
    await refused(start, joined.head);
    // Another room's anchor, a shape that is not a state, and an encoding
    // that is not the canonical one.
    await expect(
      verifyRollingStart(start, randomHex(64), middle.head),
    ).rejects.toThrow();
    await refused({ ...start, extra: 1 });
    await refused({ change: start.change, state: [...start.state, 0] });
    await refused(altered((state) => (state[6] = 1)));
    // The founding record is where a proof starts at the anchor.
    const first = (await rollingStartAt(chain, view.anchor))!;
    expect(first.index).toBe(0);
    expect(first.genesis).toEqual(chain.genesis);
    expect(await rollingStartAt(chain, randomHex(64))).toBeUndefined();
  }, 60_000);
});
