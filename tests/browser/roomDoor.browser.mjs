/**
 * The words-and-PIN door in browsers, against a signaling server that speaks
 * protocol 8 (p2party-server, feat/signaling-v8-door):
 *
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55601/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomDoor.browser.mjs
 *
 * H creates a room with the door on and holds it. L joins by invitation,
 * keeping to the coordinator (allowDirect: false). P1 types the words and
 * PIN in another browser and is admitted through the door; a wrong PIN finds
 * no door. Then H leaves: P1, which consented to hold the door, takes it
 * over, and P2 arrives through it. The report is JSON, with the checks
 * of spec section 6 that a single machine can make:
 *
 * - R1: L's page opens no socket to the door's operator and its peer
 *   connections name no ICE server at all (the harness refuses any);
 * - R2: P1 holds no link to L, and no description L made reaches P1.
 */
import assert from "node:assert/strict";
import process from "node:process";
import { call, invite, openHarness, ready, state } from "./roomHarness.mjs";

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
const groupId = crypto.randomUUID().replaceAll("-", "");
const wait = (peer, check, arg, timeout = 30_000) =>
  peer.p.waitForFunction(check, arg, { timeout });
const report = {};
try {
  const t0 = performance.now();
  const h = await harness.newPeer(groupId, "H", true, true, {
    door: { ...door, open: true },
  });
  await wait(h, () => window.current?.door?.holding === true);
  report.holdMs = Math.round(performance.now() - t0);
  const words = await h.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
  }));
  assert.ok(words.name && words.words, "The opener shows the door's words.");

  // L comes in by invitation and keeps to the coordinator (R2).
  const l = await harness.newPeer(groupId, "L", false, false, { door });
  await invite(h, l);
  await ready([h, l]);

  // P1 arrives through the door with the words and PIN.
  const t1 = performance.now();
  const p1 = await harness.newPeer(groupId, "P1", false, true, {
    door,
    arrive: words,
  });
  await wait(p1, () => window.entry, undefined, 60_000);
  report.entry = await p1.p.evaluate(() => [window.entry, window.entryDetail]);
  assert.equal(report.entry[0], "admitted");
  report.admissionMs = Math.round(performance.now() - t1);
  p1.card = await p1.p.evaluate(() => window.room.contact);
  await ready([h, l, p1]);
  // The arrival closed its signaling socket once admitted.
  await p1.p.waitForTimeout(500);
  report.arrivalSockets = p1.sockets;
  assert.ok(p1.sockets.length >= 1 && p1.sockets.every((s) => s.closed));

  // Texts reach everyone.
  await call(h, "send", "hello through the door");
  await call(p1, "send", "hello from P1");
  for (const peer of [h, l, p1])
    for (const text of ["hello through the door", "hello from P1"])
      if (peer !== (text.includes("P1") ? p1 : h))
        await wait(peer, (t) => window.chat.some((m) => m.text === t), text);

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

  // R1: the private member never contacted the door's operator.
  report.r1 = {
    sockets: l.sockets.map((s) => s.url),
    strays: harness.strays.filter((s) => s.startsWith("L:")),
  };
  assert.deepEqual(report.r1.sockets, []);
  assert.deepEqual(report.r1.strays, []);
  // R2: P1 holds no link to L; L is reached only through the coordinator.
  report.r2 = await p1.p.evaluate((lId) => {
    const s = window.current;
    return {
      linkedToL: s.connected.includes(lId),
      relayedL: s.relayed.includes(lId),
    };
  }, l.card.identity);
  assert.equal(report.r2.linkedToL, false);

  // P1 consented to hold the door and holds its key now.
  await wait(p1, () => window.current?.door?.key === true);
  // The room's door holder: the first-ranked of H and P1.
  report.holderBefore = (await p1.p.evaluate(() => window.current.door.holding))
    ? "P1"
    : "H";
  // L leaves. A member that keeps to the coordinator could not vote on a
  // coordinator handoff, which needs the new roster's majority too.
  await call(l, "leave");
  await wait(p1, () => window.current?.members.length === 2);
  // H leaves: it passes the door to P1, the remaining eligible holder, and
  // the room certifies P1 as coordinator with H's reserved vote.
  const t2 = performance.now();
  await call(h, "leave");
  await wait(
    p1,
    () => window.current?.door?.holding === true,
    undefined,
    90_000,
  );
  report.takeoverMs = Math.round(performance.now() - t2);
  await h.context.close();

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
    door,
    arrive: words,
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
}
