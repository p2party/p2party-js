import "./support/environment";
import { afterEach, describe, expect, setSystemTime, test } from "bun:test";
import { admit, group, member, randomHex } from "./support/rollingGroup";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  proveRollingJoin,
  signRollingDisconnect,
  verifyRollingDisconnect,
  rollingDeparture,
  rollingHandoff,
  signRollingAlive,
  signRollingLoss,
  signRollingProbe,
  verifyRollingAlive,
  verifyRollingLoss,
  verifyRollingProbe,
  verifyRollingChain,
  ROLLING_PROBE_GRACE_MS,
  ROLLING_PROBE_TTL_MS,
} from "../../src/rooms/rollingGroupMembership";

afterEach(() => setSystemTime());

describe("corroborating a disconnected ordinary member", () => {
  test("two authenticated witnesses and a timed personal challenge let remote voters help remove a leaf, subject to the existing joint quorum", async () => {
    const {
      view,
      devices: [host, witness, a, b, target, remaining],
    } = await group(6);
    const targetId = target.card.identity,
      p = await rollingDeparture(view, targetId);
    const time = Date.now();
    setSystemTime(time);
    const votes = await Promise.all(
      [host, witness].map((d) =>
        d.voter.vote(view, p, { disconnectedMember: targetId }),
      ),
    );
    const proofs = await Promise.all(
      [a, b].map(async (d) => {
        const challenge = await signRollingProbe(view, d.signer, targetId);
        const lossEvidence = await Promise.all(
          [host, witness].map((w) =>
            signRollingLoss(
              view,
              w.signer,
              challenge,
              time - ROLLING_PROBE_GRACE_MS,
            ),
          ),
        );
        return { challenge, lossEvidence, challengeUnanswered: targetId };
      }),
    );
    await expect(a.voter.vote(view, p, proofs[0])).rejects.toThrow("grace");
    setSystemTime(time + ROLLING_PROBE_GRACE_MS);
    await expect(
      a.voter.vote(view, p, {
        ...proofs[0],
        lossEvidence: [proofs[0].lossEvidence[0]],
      }),
    ).rejects.toThrow("Two independent");
    await expect(
      a.voter.vote(view, p, {
        ...proofs[0],
        lossEvidence: [proofs[0].lossEvidence[0], proofs[0].lossEvidence[0]],
      }),
    ).rejects.toThrow("distinct");
    await expect(b.voter.vote(view, p, proofs[0])).rejects.toThrow(
      "own current",
    );
    await expect(
      a.voter.vote(view, p, {
        ...proofs[0],
        challengeUnanswered: remaining.card.identity,
      }),
    ).rejects.toThrow("disconnect");
    const remote = await a.voter.vote(view, p, structuredClone(proofs[0]));
    await expect(
      certifyRollingChange(view, p, [...votes, remote]),
    ).rejects.toThrow("majorities");
    const final = await b.voter.vote(view, p, structuredClone(proofs[1]));
    const certificate = await certifyRollingChange(view, p, [
      ...votes,
      remote,
      final,
    ]);
    const next = await applyRollingCertificate(
      view,
      structuredClone(certificate),
    );
    expect(next.members.map((x) => x.identity)).not.toContain(targetId);
    expect(next.host).toBe(host.card.identity);
    expect(Object.keys(certificate).sort()).toEqual(["proposal", "votes"]);
    expect(Object.isFrozen(certificate)).toBe(true);
    expect(Object.isFrozen(certificate.votes)).toBe(true);
    await expect(
      verifyRollingLoss(next, proofs[0].challenge, proofs[0].lossEvidence[0]),
    ).rejects.toThrow("room or epoch");
  });

  test("a valid target response cancels that voter’s probe, and stale signed loss cannot be reused under a fresh or superseding challenge", async () => {
    const {
        view,
        chain,
        devices: [h, w, v, t],
      } = await group(4),
      now = Date.now();
    setSystemTime(now);
    const id = t.card.identity,
      remove = await rollingDeparture(view, id),
      token = randomHex(16);
    const challenge = await signRollingProbe(view, v.signer, id, token),
      lossEvidence = await Promise.all(
        [h, w].map((d) =>
          signRollingLoss(
            view,
            d.signer,
            challenge,
            now - ROLLING_PROBE_GRACE_MS,
          ),
        ),
      );
    const alive = await signRollingAlive(view, t.signer, challenge);
    const sameEpoch = await verifyRollingChain(
      structuredClone(chain),
      view.anchor,
      view.head,
    );
    expect(sameEpoch).not.toBe(view);
    await expect(
      verifyRollingAlive(view, challenge, {
        ...alive,
        signature: lossEvidence[0].signature,
      }),
    ).rejects.toThrow("signature");
    await expect(verifyRollingLoss(view, challenge, alive)).rejects.toThrow();
    expect(
      (
        await verifyRollingAlive(
          sameEpoch,
          structuredClone(challenge),
          structuredClone(alive),
        )
      ).from,
    ).toBe(id);
    setSystemTime(now + ROLLING_PROBE_GRACE_MS);
    await expect(
      v.voter.vote(view, remove, {
        challenge,
        lossEvidence,
        challengeUnanswered: id,
      }),
    ).rejects.toThrow("answered");
    const next = await signRollingProbe(sameEpoch, v.signer, id);
    await expect(
      verifyRollingLoss(view, next, lossEvidence[0]),
    ).rejects.toThrow("match");
    await expect(
      v.voter.vote(view, remove, {
        challenge,
        lossEvidence,
        challengeUnanswered: id,
      }),
    ).rejects.toThrow("own current");
    const reusedNonce = await signRollingProbe(view, v.signer, id, token);
    expect(reusedNonce.signature).not.toBe(challenge.signature);
    await expect(
      verifyRollingLoss(view, reusedNonce, lossEvidence[0]),
    ).rejects.toThrow();
    await expect(
      verifyRollingAlive(view, reusedNonce, alive),
    ).rejects.toThrow();
    setSystemTime(reusedNonce.issuedAt + ROLLING_PROBE_TTL_MS);
    await expect(verifyRollingProbe(view, reusedNonce)).rejects.toThrow(
      "time window",
    );
    await expect(
      v.voter.vote(view, remove, {
        challenge: reusedNonce,
        lossEvidence,
        challengeUnanswered: id,
      }),
    ).rejects.toThrow("time window");
  });

  test("observers cannot answer as the target, sign for outsiders, skip grace, or apply this mechanism to host succession or two-person rooms", async () => {
    const {
        view,
        devices: [h, w, v, t],
      } = await group(4),
      other = await group(4),
      outsider = await member("Outsider"),
      pair = await group(2);
    const time = Date.now(),
      target = t.card.identity;
    setSystemTime(time);
    await expect(
      signRollingProbe(
        pair.view,
        pair.host.signer,
        pair.devices[1].card.identity,
      ),
    ).rejects.toThrow("four");
    await expect(
      signRollingProbe(view, v.signer, h.card.identity),
    ).rejects.toThrow("ordinary");
    await expect(
      signRollingProbe(view, v.signer, v.card.identity),
    ).rejects.toThrow("distinct");
    await expect(
      signRollingProbe(view, v.signer, outsider.card.identity),
    ).rejects.toThrow("uncertified");
    const probe = await signRollingProbe(view, v.signer, target);
    await expect(
      verifyRollingProbe(view, { ...probe, nonce: randomHex(16) }),
    ).rejects.toThrow("signature");
    await expect(verifyRollingProbe(other.view, probe)).rejects.toThrow(
      "room or epoch",
    );
    await expect(signRollingAlive(view, h.signer, probe)).rejects.toThrow(
      "target",
    );
    await expect(
      signRollingLoss(view, w.signer, probe, time - 100),
    ).rejects.toThrow("grace");
    const lostAt = time - ROLLING_PROBE_GRACE_MS;
    await expect(
      signRollingLoss(view, v.signer, probe, lostAt),
    ).rejects.toThrow("independent");
    await expect(
      signRollingLoss(view, t.signer, probe, lostAt),
    ).rejects.toThrow("independent");
    await expect(
      signRollingLoss(view, outsider.signer, probe, lostAt),
    ).rejects.toThrow("uncertified");
    const loss = await signRollingLoss(view, h.signer, probe, lostAt);
    await expect(
      verifyRollingLoss(view, probe, { ...loss, from: w.card.identity }),
    ).rejects.toThrow("signature");
    setSystemTime(time + ROLLING_PROBE_GRACE_MS);
    const inputs = {
      challenge: probe,
      lossEvidence: [loss, loss],
      challengeUnanswered: target,
    };
    await expect(
      v.voter.vote(view, await rollingHandoff(view, v.card.identity), inputs),
    ).rejects.toThrow("disconnect");
    await expect(
      v.voter.vote(view, await rollingDeparture(view, w.card.identity), inputs),
    ).rejects.toThrow("disconnect");
  });
});

describe("pausing a disconnected member's seat", () => {
  async function paused5() {
    const g = await group(5, true);
    const [host, , , , target] = g.devices;
    const targetId = target.card.identity,
      pause = await rollingDeparture(g.view, targetId, true);
    const lostAt = Date.now();
    setSystemTime(lostAt + ROLLING_PROBE_GRACE_MS);
    const observation = await signRollingDisconnect(
      g.view,
      host.signer,
      targetId,
      lostAt,
    );
    return { ...g, host, target, targetId, pause, observation, lostAt };
  }

  test("a voter with no link and no signed observation cannot pause anyone", async () => {
    const {
      view,
      devices: [, , , d],
      pause,
    } = await paused5();
    await expect(d.voter.vote(view, pause)).rejects.toThrow("disconnect");
    await expect(d.voter.vote(view, pause, {})).rejects.toThrow("disconnect");
  });

  test("the coordinator's signed disconnect lets voters without a link pause the seat, never retire it", async () => {
    const {
      view,
      devices: [host, a, b, c],
      targetId,
      pause,
      observation,
    } = await paused5();
    const votes = [
      await host.voter.vote(view, pause, { disconnectedMember: targetId }),
      ...(await Promise.all(
        [a, b].map((d) =>
          d.voter.vote(view, pause, {
            observedDisconnect: structuredClone(observation),
          }),
        ),
      )),
    ];
    const paused = await applyRollingCertificate(
      view,
      await certifyRollingChange(view, pause, votes),
    );
    expect(paused.members.map((m) => m.identity)).not.toContain(targetId);
    expect(paused.paused?.map((m) => m.identity)).toEqual([targetId]);
    await expect(
      c.voter.vote(view, await rollingDeparture(view, targetId), {
        observedDisconnect: observation,
      }),
    ).rejects.toThrow("disconnect");
  });

  test("a forged or replayed observation is refused", async () => {
    const {
      view,
      chain,
      devices: [host, a, b, c, target],
      targetId,
      pause,
      observation,
      lostAt,
    } = await paused5();
    // Altered after signing, or claimed for another observer.
    await expect(
      verifyRollingDisconnect(view, { ...observation, lostAt: lostAt - 1 }),
    ).rejects.toThrow();
    await expect(
      verifyRollingDisconnect(view, {
        ...observation,
        observer: a.card.identity,
      }),
    ).rejects.toThrow();
    // About another member, or signed by the departed member itself.
    await expect(
      c.voter.vote(view, await rollingDeparture(view, b.card.identity, true), {
        observedDisconnect: observation,
      }),
    ).rejects.toThrow("disconnect");
    await expect(
      signRollingDisconnect(view, target.signer, targetId, lostAt),
    ).rejects.toThrow("own disconnect");
    // Dated in the future, or before its grace period ended.
    await expect(
      signRollingDisconnect(view, host.signer, targetId, Date.now()),
    ).rejects.toThrow("grace");
    await expect(
      verifyRollingDisconnect(view, {
        ...observation,
        lostAt: Date.now() + 10 * ROLLING_PROBE_GRACE_MS,
      }),
    ).rejects.toThrow();
    // Replayed at a later head, after the member came back.
    const votes = await Promise.all(
      [host, a, b].map((d) =>
        d.voter.vote(view, pause, { observedDisconnect: observation }),
      ),
    );
    const certificate = await certifyRollingChange(view, pause, votes);
    chain.certificates.push(certificate);
    const paused = await applyRollingCertificate(view, certificate);
    // Its return is one add: a paused member has no seat to take.
    const back = await admit(chain, paused, [host, a, b, c], target);
    expect(back.members).toContainEqual(target.card);
    expect(back.paused).toBeUndefined();
    await expect(verifyRollingDisconnect(back, observation)).rejects.toThrow(
      "room or epoch",
    );
    await expect(
      c.voter.vote(back, await rollingDeparture(back, targetId, true), {
        observedDisconnect: observation,
      }),
    ).rejects.toThrow("room or epoch");
  });

  test("a pause is lifted by proof of presence, and the member votes again", async () => {
    const {
      view,
      chain,
      devices: [host, a, b, c, target],
      targetId,
      pause,
      observation,
    } = await paused5();
    const votes = await Promise.all(
      [host, a, b].map((d) =>
        d.voter.vote(view, pause, { observedDisconnect: observation }),
      ),
    );
    const certificate = await certifyRollingChange(view, pause, votes);
    chain.certificates.push(certificate);
    const paused = await applyRollingCertificate(view, certificate);
    // The returning tab signs the coordinator's fresh grant over the current
    // head with its certified identity; the members certify its return.
    const grant = await authorizeRollingJoin(paused, target.card, host.signer);
    await expect(proveRollingJoin(paused, grant, c.signer)).rejects.toThrow(
      "different candidate",
    );
    const proof = await proveRollingJoin(paused, grant, target.signer);
    const restored = await applyRollingCertificate(
      paused,
      await certifyRollingChange(
        paused,
        proof,
        await Promise.all(
          [host, a, b, c].map((d) => d.voter.vote(paused, proof)),
        ),
      ),
    );
    expect(restored.members.map((m) => m.identity)).toContain(targetId);
    expect(restored.paused ?? []).toEqual([]);
    const next = await rollingDeparture(restored, c.card.identity, true);
    await expect(
      target.voter.vote(restored, next, {
        disconnectedMember: c.card.identity,
      }),
    ).resolves.toBeDefined();
  });
});
