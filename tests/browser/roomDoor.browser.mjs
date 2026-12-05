/**
 * The words-and-PIN door in browsers, against a signaling server that speaks
 * protocol 8 (p2party-server):
 *
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55601/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomDoor.browser.mjs
 *
 * H creates a room with the door on and holds it. L joins by invitation and
 * links to everyone; R joins by invitation and keeps to the coordinator
 * (allowDirect: false). P1 types the words and PIN in another browser and is
 * admitted through the door; a wrong PIN finds no door. Then R, L and H
 * leave: P1, which consented to hold the door, takes it over, and P2 arrives
 * through it. Every page uses STUN, from two operators: the door's operator
 * (its directory entry names 127.0.0.1) and another (`localhost`). Each page
 * has its own STUN port per operator, so requests count per page. The
 * report is JSON, with the checks of spec section 6 that one machine can
 * make:
 *
 * - R1: L and R open no socket to the door's operator, send its STUN servers
 *   no request, and none of their peer connections names its host; L does
 *   use the other operator's STUN, so the check can fail;
 * - R2: no description or candidate R made is applied by any member but the
 *   coordinator (L, P1), and none of them holds a link to R;
 * - a newcomer learns who holds the door once it takes its seat, though the
 *   holder announced it while the newcomer was arriving.
 */
import assert from "node:assert/strict";
import process from "node:process";
import {
  call,
  invite,
  openHarness,
  ready,
  state,
  stunServer,
} from "./roomHarness.mjs";

const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55601/ws";
// One STUN port per page and operator: the door's operator is 127.0.0.1,
// the other operator localhost.
const stun = {};
for (const name of ["H", "L", "R", "P1", "P2"])
  stun[name] = { door: await stunServer(), other: await stunServer() };
const lookup = (name) => [
  `stun:127.0.0.1:${String(stun[name].door.port)}`,
  `stun:localhost:${String(stun[name].other.port)}`,
];
const door = {
  instances: [
    {
      origin: "https://door-a.test",
      operator: { key: "ed25519.local-door-operator" },
      roles: {
        signal: { url: signal },
        lookup: { urls: [`stun:127.0.0.1:${String(stun.H.door.port)}`] },
      },
    },
  ],
};
const peer = (name) => ({ door, lookupUrls: lookup(name), useStun: true });
const doorRequests = (name) => stun[name].door.counts.requests;
const otherRequests = (name) => stun[name].other.counts.requests;
const harness = await openHarness();
const groupId = crypto.randomUUID().replaceAll("-", "");
const wait = (peer, check, arg, timeout = 30_000) =>
  peer.p.waitForFunction(check, arg, { timeout });
const report = {};
try {
  const t0 = performance.now();
  const h = await harness.newPeer(groupId, "H", true, true, {
    ...peer("H"),
    door: { ...door, open: true },
  });
  await wait(h, () => window.current?.door?.holding === true);
  report.holdMs = Math.round(performance.now() - t0);
  const words = await h.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
  }));
  assert.ok(words.name && words.words, "The opener shows the door's words.");

  // L comes in by invitation and links to everyone; R keeps to the
  // coordinator (R2).
  const l = await harness.newPeer(groupId, "L", false, true, peer("L"));
  await invite(h, l);
  await ready([h, l]);
  const r = await harness.newPeer(groupId, "R", false, false, peer("R"));
  await invite(h, r);
  await ready([h, l, r]);
  // H announced that it holds the door before L and R arrived: each hears
  // it once it is seated.
  for (const member of [l, r])
    await wait(
      member,
      (hId) => window.current?.door?.holder === hId,
      h.card.identity,
      10_000,
    );

  // P1 arrives through the door with the words and PIN.
  const t1 = performance.now();
  const p1 = await harness.newPeer(groupId, "P1", false, true, {
    ...peer("P1"),
    arrive: words,
  });
  await wait(p1, () => window.entry, undefined, 60_000);
  report.entry = await p1.p.evaluate(() => [window.entry, window.entryDetail]);
  assert.equal(report.entry[0], "admitted");
  report.admissionMs = Math.round(performance.now() - t1);
  // Where the admission's time went, in the arrival's page.
  report.admissionSteps = await p1.p.evaluate(() => {
    const start = window.steps[0]?.[1] ?? 0;
    return window.steps.map(([step, at]) => step + "@" + String(at - start));
  });
  p1.card = await p1.p.evaluate(() => window.room.contact);
  await ready([h, l, r, p1]);
  // The arrival closed its signaling socket once admitted.
  await p1.p.waitForTimeout(500);
  report.arrivalSockets = p1.sockets;
  assert.ok(p1.sockets.length >= 1 && p1.sockets.every((s) => s.closed));

  // Texts reach everyone; L and P1 link directly, with STUN.
  await call(h, "send", "hello through the door");
  await call(p1, "send", "hello from P1");
  for (const member of [h, l, r, p1])
    for (const text of ["hello through the door", "hello from P1"])
      if (member !== (text.includes("P1") ? p1 : h))
        await wait(member, (t) => window.chat.some((m) => m.text === t), text);
  await wait(
    l,
    (id) => window.current?.connected.includes(id),
    p1.card.identity,
  );

  // A wrong PIN finds no door.
  const wrong = await harness.newPeer(groupId, "Wrong", false, true, {
    door,
    arrive: {
      name: words.name,
      words: words.words
        .split(" ")
        .map((w, i) =>
          i === 3 ? (w === "abandon" ? "ability" : "abandon") : w,
        )
        .join(" "),
    },
  });
  await wait(wrong, () => window.entryError ?? window.entry);
  report.wrongPin = await wrong.p.evaluate(() => window.entryError);
  assert.equal(report.wrongPin, "DoorAbsent");

  // R1: the private members never contacted the door's operator, by socket
  // or by STUN, and named none of its hosts in any peer connection. L used
  // the other operator's STUN, so a leak would have shown.
  const iceOf = (member) => member.p.evaluate(() => window.iceServers);
  report.r1 = {
    sockets: [...l.sockets, ...r.sockets].map((s) => s.url),
    strays: harness.strays.filter((s) => /^(L|R):/u.test(s)),
    stun: Object.fromEntries(
      ["H", "L", "R", "P1"].map((name) => [
        name,
        { door: doorRequests(name), other: otherRequests(name) },
      ]),
    ),
    ice: { L: await iceOf(l), R: await iceOf(r) },
  };
  assert.deepEqual(report.r1.sockets, []);
  assert.deepEqual(report.r1.strays, []);
  assert.equal(doorRequests("L"), 0);
  assert.equal(doorRequests("R"), 0);
  assert.ok(otherRequests("L") > 0, "L uses the other operator's STUN.");
  assert.ok(doorRequests("H") + doorRequests("P1") > 0, "Door STUN counts.");
  for (const urls of [...report.r1.ice.L, ...report.r1.ice.R])
    assert.ok(
      urls.every((url) => !url.includes("127.0.0.1")),
      String(urls),
    );

  // R2: nothing R made reaches a member other than the coordinator, and
  // none of them holds a link to R.
  const rFingerprint = r.card.fingerprint.toUpperCase().match(/../g).join(":");
  const rPorts = await r.p.evaluate(() =>
    window.local
      .flatMap((text) => [
        ...text.matchAll(/candidate:\S+ \d \S+ \d+ \S+ (\d+) typ/gu),
      ])
      .map((m) => m[1]),
  );
  const appliedBy = (member) => member.p.evaluate(() => window.applied);
  const fromR = (applied) =>
    applied.filter(
      (text) =>
        text.toUpperCase().includes(rFingerprint) ||
        rPorts.some((port) => new RegExp(` ${port} typ `, "u").test(text)),
    );
  report.r2 = { rPorts: rPorts.length };
  for (const member of [l, p1])
    report.r2[member.name] = {
      applied: fromR(await appliedBy(member)).length,
      ...(await member.p.evaluate((rId) => {
        const s = window.current;
        return {
          linkedToR: s.connected.includes(rId),
          relayedR: s.relayed.includes(rId),
        };
      }, r.card.identity)),
    };
  assert.ok(rPorts.length > 0, "R made candidates.");
  for (const name of ["L", "P1"]) {
    assert.equal(report.r2[name].applied, 0, name);
    assert.equal(report.r2[name].linkedToR, false, name);
  }
  // The check can fail: the coordinator did apply what R made.
  assert.ok(fromR(await appliedBy(h)).length > 0, "H applied R's link.");

  // P1 consented to hold the door and holds its key now.
  await wait(p1, () => window.current?.door?.key === true);
  // The room's door holder: the first-ranked of H and P1.
  report.holderBefore = (await p1.p.evaluate(() => window.current.door.holding))
    ? "P1"
    : "H";
  // R leaves: a member that keeps to the coordinator could not vote on a
  // coordinator handoff, which needs the new roster's majority too. Then L.
  // Each departure rotates the door's words (finding 3); a member that
  // voted on a rotation in flight cannot sign its leave for that epoch, so
  // each leave waits for the rotation before it.
  const leave = (member) =>
    call(member, "leave").catch(async (error) => {
      report.leaveFailed = {
        who: member.name,
        error: String(error),
        states: Object.fromEntries(
          await Promise.all(
            [h, l, r, p1].map(async (m) => [m.name, await state(m)]),
          ),
        ),
      };
      throw error;
    });
  const rotation = async (before) => {
    await wait(
      p1,
      (epoch) =>
        window.current?.door?.epoch > epoch &&
        !!window.current.door.words &&
        !window.current.door.pending,
      before,
      60_000,
    );
    return p1.p.evaluate(() => window.current.door.epoch);
  };
  const epochBefore = await p1.p.evaluate(() => window.current.door.epoch);
  await leave(r);
  await wait(p1, () => window.current?.members.length === 3);
  const afterR = await rotation(epochBefore);
  await leave(l);
  await wait(p1, () => window.current?.members.length === 2);
  await rotation(afterR);
  const rotated = await p1.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
    epoch: window.current.door.epoch,
  }));
  report.rotation = { from: epochBefore, to: rotated.epoch };
  assert.notEqual(rotated.words, words.words);
  // H leaves, and the room certifies P1 as coordinator with H's reserved
  // vote. Its departure rotates the words again; if H had turned the door
  // on last, no eligible holder remains and the door closes, and P1 opens
  // it again itself.
  const t2 = performance.now();
  await call(h, "leave");
  await wait(
    p1,
    (hId) =>
      window.current?.coordinator !== hId &&
      !window.current?.door?.pending &&
      // H knew the words: they are stale until the room replaces them.
      !window.current?.door?.stale &&
      (window.current?.door?.state === "off" ||
        (window.current?.door?.holding === true &&
          !!window.current?.door?.words)),
    h.card.identity,
    120_000,
  );
  if ((await p1.p.evaluate(() => window.current.door.state)) === "off") {
    report.reopened = true;
    await call(p1, "setDoor", true);
    await wait(p1, () => window.current?.door?.holding === true);
  }
  report.takeoverMs = Math.round(performance.now() - t2);
  await h.context.close();
  const current = await p1.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
  }));

  // The room certified a new coordinator.
  await wait(
    p1,
    (hId) =>
      window.current?.phase === "ready" && window.current.coordinator !== hId,
    h.card.identity,
    120_000,
  );
  report.electedMs = Math.round(performance.now() - t2);
  report.coordinator =
    (await p1.p.evaluate(() => window.current.coordinator)) === p1.card.identity
      ? "P1"
      : "L";
  // P2 arrives through P1's door.
  const t3 = performance.now();
  const p2 = await harness.newPeer(groupId, "P2", false, true, {
    ...peer("P2"),
    arrive: current,
  });
  await wait(p2, () => window.entry ?? window.entryError, undefined, 90_000);
  [report.secondArrival, report.secondDetail] = await p2.p.evaluate(() => [
    window.entry ?? window.entryError,
    window.entryDetail,
  ]);
  report.secondAdmissionMs = Math.round(performance.now() - t3);
  assert.equal(report.secondArrival, "admitted");
  report.states = Object.fromEntries(
    await Promise.all(
      [p1, p2].map(async (peer) => [peer.name, await state(peer)]),
    ),
  );
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.log(JSON.stringify(report, null, 2));
  throw error;
} finally {
  await harness.close();
  for (const ports of Object.values(stun)) {
    ports.door.close();
    ports.other.close();
  }
}
