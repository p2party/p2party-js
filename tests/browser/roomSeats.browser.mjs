/**
 * A join that breaks between "added" and "learned" returns to its seat, in
 * browsers:
 *
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55612/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomSeats.browser.mjs
 *
 * In rooms of two and three, one link is cut at each point a guest can
 * lose its admission: the coordinator's commit of the guest's `add`
 * (`add`), the guest's proof that it learned it (`proof`), and the commit
 * of its seat (`seat`). Through an introduction, the guest tries again as
 * the same identity (`window.reopen`, what a page does on its own after a
 * failure); through the words-and-PIN door, `enterThroughDoor` knocks
 * again by itself. Each time the guest ends up in exactly one seat, every
 * member holds the same roster with nobody arriving, and messages flow.
 * A seat nobody took keeps nobody else out of a room of two. A reply that
 * names a member whose link the coordinator is setting up again is refused
 * at once, and leaves that link alone.
 */
import assert from "node:assert/strict";
import process from "node:process";
import {
  call,
  cut,
  invite,
  openHarness,
  ready,
  state,
} from "./roomHarness.mjs";

const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55601/ws";
const door = {
  instances: [
    {
      origin: "https://door-a.test",
      operator: { key: "ed25519.local-door-operator" },
      roles: { signal: { url: signal } },
    },
  ],
};
const harness = await openHarness();
const report = { introduction: [], door: [] };

/** The coordinator's certified roster, as one page holds it. */
const seats = (peer, of) =>
  peer.p.evaluate(async (of) => {
    const { verifyRollingChain } = await import("/room.js");
    const { chain } = window.room.checkpoint();
    const view = await verifyRollingChain(chain);
    // The certified changes that concern `of`: added, seated, paused
    // ("remove+retain"), retired.
    const subject = (p) =>
      p.type === "add"
        ? p.grant.member.identity
        : p.type === "seat"
          ? p.member
          : p.type === "remove"
            ? p.departed
            : undefined;
    return {
      members: view.members.map((m) => m.identity),
      arriving: (view.arriving ?? []).map((m) => m.identity),
      changes: chain.certificates
        .map((c) => c.proposal)
        .filter((p) => of && subject(p) === of)
        .map((p) => p.type + (p.retain ? "+retain" : "")),
    };
  }, of);
const wait = (peer, predicate, arg, timeout = 60_000) =>
  peer.p.waitForFunction(predicate, arg, { timeout });

async function room(size, options = {}) {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, options);
  const members = [host];
  for (let i = 1; i < size - 1; i++) {
    members.push(await harness.newPeer(id, "Member " + i));
    await invite(host, members[i]);
    await ready(members);
  }
  return { id, host, members };
}

/** Every member, the guest included, holds the same full roster, the guest
 * was added once, and a message from the guest reaches everyone. */
async function recovered(members, guest, label) {
  await ready([...members, guest], { timeout: 60_000 });
  const everyone = [...members, guest];
  for (const peer of everyone) {
    const now = await seats(peer, guest.card.identity);
    assert.equal(now.members.length, everyone.length, label);
    assert.deepEqual(now.arriving, [], label);
    // One admission and one seat. A seat the room paused while its member
    // was away is returned to by an `add` of that member, as before.
    const [first, ...rest] = now.changes.join(" ").split(" remove+retain ");
    assert.equal(first, "add seat", label + ": " + now.changes.join(" "));
    for (const after of rest)
      assert.equal(after, "add", label + ": " + now.changes.join(" "));
  }
  await call(guest, "send", label);
  for (const peer of members)
    await wait(peer, (text) => window.chat.some((m) => m.text === text), label);
}

/** Through an introduction: the codes pass between the pages. */
async function introduced(size, point, vault = false) {
  const label = `introduction ${size} ${point}${vault ? " vault" : ""}`;
  const { id, host, members } = await room(size);
  // With `vault`, the identity is kept where a reload keeps it.
  const guest = await harness.newPeer(id, "Guest", false, true, { vault });
  if (point === "proof") await cut(guest, host.card.identity, "seat", "seat");
  else await cut(host, guest.card.identity, "commit", point);
  const offer = await call(host, "createInvite");
  const reply = await call(guest, "answerInvite", offer, host.card);
  await call(host, "acceptAnswer", reply, guest.card).catch(() => {});
  const cutter = point === "proof" ? guest : host;
  await wait(cutter, () => window.cuts === 1);
  const broken = await seats(host);
  if (point === "seat") {
    // The guest proved it learned of its admission: the seat is its own,
    // and the room waits for it as for any member whose link dropped.
    assert.ok(broken.members.includes(guest.card.identity), label);
  } else {
    // Added and never seated: not a member, and in nobody's way.
    assert.deepEqual(broken.arriving, [guest.card.identity], label);
    await wait(host, () => window.current.canInvite);
  }
  // The guest's join failed; it tries again as the same identity.
  await wait(guest, () => window.current?.phase === "unavailable");
  const again = await guest.p.evaluate(() => window.reopen());
  assert.deepEqual(again, guest.card, label);
  // A room of two waits for its seated member: the coordinator names it.
  const named = point === "seat" && size === 2 ? [guest.card.identity] : [];
  const code = await call(host, "createInvite", ...named);
  const answer = await call(guest, "answerInvite", code, host.card);
  await call(host, "acceptAnswer", answer, guest.card);
  await recovered(members, guest, label);
  for (const peer of [...members, guest]) await peer.context.close();
  return { size, point, recovered: true, ...(vault && { vault }) };
}

/** Through the words-and-PIN door: the arrival knocks again by itself. */
async function throughDoor(size, point) {
  const label = `door ${size} ${point}`;
  const { id, host, members } = await room(size, {
    door: { ...door, open: true },
  });
  await wait(host, () => window.current?.door?.holding === true);
  const words = await host.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
  }));
  if (point !== "proof") await cut(host, "candidate", "commit", point);
  const started = performance.now();
  const guest = await harness.newPeer(id, "Guest", false, true, {
    door,
    arrive: { ...words, patienceMs: 60_000 },
    ...(point === "proof" && {
      cut: { target: host.card.identity, kind: "seat", proposal: "seat" },
    }),
  });
  await wait(guest, () => window.entry || window.entryError, undefined, 90_000);
  const entry = await guest.p.evaluate(() => [
    window.entry,
    window.entryDetail,
    window.cuts,
  ]);
  if (entry[0] !== "admitted")
    console.error(
      label,
      await guest.p.evaluate(() => ({
        steps: window.steps,
        errors: window.errors,
      })),
      await Promise.all(members.map(state)),
    );
  assert.equal(entry[0], "admitted", label + ": " + String(entry[1]));
  const cutter = point === "proof" ? guest : host;
  assert.equal(await cutter.p.evaluate(() => window.cuts), 1, label);
  guest.card = await guest.p.evaluate(() => window.room.contact);
  await recovered(members, guest, label);
  const steps = await guest.p.evaluate(
    () => window.steps.filter(([step]) => step === "retrying").length,
  );
  const { changes } = await seats(host, guest.card.identity);
  for (const peer of [...members, guest]) await peer.context.close();
  return {
    size,
    point,
    recovered: true,
    retries: steps,
    changes: changes.join(" "),
    ms: Math.round(performance.now() - started),
  };
}

/** A seat nobody took keeps nobody out of a room of two, and its owner can
 * still take it later. */
async function pastUntakenSeat() {
  const { id, host } = await room(2);
  const absent = await harness.newPeer(id, "Never arrived");
  await cut(host, absent.card.identity, "commit", "add");
  const offer = await call(host, "createInvite");
  const reply = await call(absent, "answerInvite", offer, host.card);
  await call(host, "acceptAnswer", reply, absent.card).catch(() => {});
  await wait(host, () => window.current.canInvite);
  const third = await harness.newPeer(id, "Third");
  await invite(host, third);
  await ready([host, third]);
  assert.deepEqual((await seats(host)).arriving, [absent.card.identity]);
  await wait(absent, () => window.current?.phase === "unavailable");
  await absent.p.evaluate(() => window.reopen());
  const code = await call(host, "createInvite");
  const answer = await call(absent, "answerInvite", code, host.card);
  await call(host, "acceptAnswer", answer, absent.card);
  await recovered([host, third], absent, "past an untaken seat");
  for (const peer of [host, third, absent]) await peer.context.close();
  return { thirdAdmittedPastUntakenSeat: true };
}

/**
 * Anyone the coordinator offers a link to at a door can answer with the card of a member that is reconnecting:
 * every member knows every card. The answer's description names that
 * member's certificate, which the answerer does not hold, so its link would
 * never authenticate; but before the fix it replaced the coordinator's link
 * being set up to that member, held the coordinator's one invitation, and
 * repeated, kept the member away. Now it is refused before anything is
 * touched.
 */
async function pendingLinkAttack() {
  const { id, host } = await room(2, { door: { ...door, open: true } });
  // The member with the lower identity sets a lost link up again, so the
  // victim's is the higher: then the coordinator holds the pending link.
  let victim;
  while (!victim) {
    const candidate = await harness.newPeer(id, "Victim");
    if (candidate.card.identity > host.card.identity) victim = candidate;
    else await candidate.context.close();
  }
  await invite(host, victim);
  const bridge = await harness.newPeer(id, "Bridge");
  await invite(host, bridge);
  await ready([host, victim, bridge]);
  const attacker = await harness.newPeer(id, "Attacker");
  // The offer the coordinator makes a guest at its words-and-PIN door (a
  // guest that already holds a seat may answer it to return to that seat),
  // answered in the victim's name.
  const epoch = await host.p.evaluate(() => window.current.door.epoch);
  const offer = await call(
    host,
    "createInvite",
    undefined,
    undefined,
    false,
    undefined,
    { door: epoch },
  );
  const forged = await attacker.p.evaluate(
    async ({ offer, host, victim }) => {
      const reply = await window.room.answerInvite(offer, host);
      const pin = victim.fingerprint.toUpperCase().match(/../g).join(":");
      return {
        ...reply,
        member: victim,
        description: {
          ...reply.description,
          sdp: reply.description.sdp.replace(
            /^a=fingerprint:sha-256 .*$/gmu,
            "a=fingerprint:sha-256 " + pin,
          ),
        },
      };
    },
    { offer, host: host.card, victim: victim.card },
  );
  // The victim's link to the coordinator drops, and the room sets it up
  // again through the third member; the victim's browser cannot finish any
  // link for now, so that one stays pending.
  await wait(
    victim,
    (id) => window.current?.connected.includes(id),
    bridge.card.identity,
  );
  await victim.p.evaluate(() => (window.blockLinks = true));
  await host.p.evaluate((id) => window.dropLink(id), victim.card.identity);
  await wait(host, (id) => window.pendingLink(id), victim.card.identity);
  const outcome = await host.p.evaluate(
    ({ forged, card }) =>
      Promise.race([
        window.room.acceptAnswer(forged, card).then(
          () => "accepted",
          (error) => "refused: " + String(error?.message ?? error),
        ),
        new Promise((resolve) => setTimeout(() => resolve("waiting"), 3000)),
      ]),
    { forged, card: victim.card },
  );
  assert.match(outcome, /^refused: This reply does not match/u);
  await call(host, "cancelInvite");
  // The victim's own link comes up once its browser can finish it.
  await victim.p.evaluate(() => (window.blockLinks = false));
  await wait(
    host,
    (id) => window.current?.connected.includes(id),
    victim.card.identity,
    90_000,
  );
  await ready([host, victim, bridge]);
  for (const peer of [host, victim, bridge, attacker])
    await peer.context.close();
  return { outcome, reconnected: true };
}

// SEAT_CASES=door:3:proof,untaken runs only those cases.
const only = process.env.SEAT_CASES?.split(",");
const runs = (name) => !only || only.some((c) => name.startsWith(c));
/** The coordinator retires a seat nobody took once its wait is over, by a
 * certified change; the identity it held may never come back. */
async function expiredSeat() {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, {
    seatWaitMs: 3000,
  });
  const absent = await harness.newPeer(id, "Never arrived");
  await cut(host, absent.card.identity, "commit", "add");
  const offer = await call(host, "createInvite");
  const reply = await call(absent, "answerInvite", offer, host.card);
  const added = performance.now();
  await call(host, "acceptAnswer", reply, absent.card).catch(() => {});
  for (;;) {
    const { arriving, changes } = await seats(host, absent.card.identity);
    if (!arriving.length) {
      assert.deepEqual(changes, ["add", "remove"]);
      break;
    }
    assert.ok(performance.now() - added < 20_000, "The seat was not retired.");
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  const retiredAfterMs = Math.round(performance.now() - added);
  // The same identity is not added again.
  await absent.p.evaluate(() => window.reopen());
  const code = await call(host, "createInvite");
  const answer = await call(absent, "answerInvite", code, host.card);
  const refused = await call(host, "acceptAnswer", answer, absent.card).then(
    () => false,
    () => true,
  );
  await new Promise((resolve) => setTimeout(resolve, 3000));
  const { members, changes } = await seats(host, absent.card.identity);
  assert.equal(members.length, 1);
  assert.deepEqual(changes, ["add", "remove"]);
  for (const peer of [host, absent]) await peer.context.close();
  return { retiredAfterMs, refusedAtAnswer: refused };
}

try {
  for (const [way, run] of [
    ["introduction", introduced],
    ["door", throughDoor],
  ])
    for (const size of [2, 3])
      for (const point of ["add", "proof", "seat"])
        if (runs(`${way}:${size}:${point}`))
          report[way].push(await run(size, point));
  if (runs("vault"))
    report.introduction.push(await introduced(2, "proof", true));
  if (runs("untaken")) report.untaken = await pastUntakenSeat();
  if (runs("pending")) report.pendingLink = await pendingLinkAttack();
  if (runs("expiry")) report.expiry = await expiredSeat();
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.log(JSON.stringify(report, null, 2));
  throw error;
} finally {
  await harness.close();
}
