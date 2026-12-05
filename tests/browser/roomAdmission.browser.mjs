/**
 * How long an arrival through the words-and-PIN door takes, in browsers,
 * against a signaling server that speaks protocol 8 (p2party-server):
 *
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55601/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomAdmission.browser.mjs
 *
 * H creates a room with the door on. Arrivals then come one at a time, each
 * in a fresh browser context, and the report gives each one's timeline from
 * Join to certified:
 *
 * - `desktop`: nothing slowed;
 * - `cpu4`: the arrival's page at a quarter of the processor (Chromium's
 *   CPU throttling), a stand-in for a phone, not a phone;
 * - `slowStunArrival`: the arrival's address lookups answer after 5 s;
 * - `slowStunCoordinator`: the coordinator's do.
 *
 * Every link trickles its candidates, so no arrival waits for a lookup:
 * each must be certified within 2 s of its link opening, and the slow
 * lookups must not add their 5 s to the admission. One machine, loopback.
 */
import assert from "node:assert/strict";
import process from "node:process";
import { openHarness, ready, stunServer } from "./roomHarness.mjs";

const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55601/ws";
const SLOW_MS = 5000;
const servers = [];
const stun = async (delayMs = 0) => {
  const server = await stunServer(delayMs);
  servers.push(server);
  return `stun:127.0.0.1:${String(server.port)}`;
};
const harness = await openHarness();
const wait = (peer, check, arg, timeout = 60_000) =>
  peer.p.waitForFunction(check, arg, { timeout });
const report = {};

/** One room and one arrival through its door; the arrival's timeline. */
async function arrive(name, { cpu, arrivalStunMs = 0, hostStunMs = 0 } = {}) {
  const groupId = crypto.randomUUID().replaceAll("-", "");
  const hostStun = await stun(hostStunMs);
  const door = {
    instances: [
      {
        origin: "https://door-a.test",
        operator: { key: "ed25519.local-door-operator" },
        roles: { signal: { url: signal }, lookup: { urls: [hostStun] } },
      },
    ],
  };
  const h = await harness.newPeer(groupId, "H-" + name, true, true, {
    door: { ...door, open: true },
    lookupUrls: [hostStun],
    useStun: true,
  });
  await wait(h, () => window.current?.door?.holding === true);
  const words = await h.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
  }));
  const p = await harness.newPeer(groupId, name, false, true, {
    door,
    lookupUrls: [await stun(arrivalStunMs)],
    useStun: true,
    arrive: words,
    cpu,
  });
  await wait(p, () => window.entry);
  const entry = await p.p.evaluate(() => [window.entry, window.entryDetail]);
  assert.equal(entry[0], "admitted", String(entry[1]));
  p.card = await p.p.evaluate(() => window.room.contact);
  await ready([h, p]);
  const steps = await p.p.evaluate(() => {
    const start = window.steps[0]?.[1] ?? 0;
    return window.steps.map(([step, at]) => [step, at - start]);
  });
  const at = (step) => steps.find(([s]) => s === step)?.[1];
  const timeline = {
    // Join pressed; the words' key derivation; the door session up and the
    // request sent; the link open; this browser certified and connected.
    derivedMs: at("checking"),
    sessionMs: at("confirming"),
    linkMs: at("link"),
    certifiedMs: at("ready"),
    linkToCertifiedMs: at("ready") - at("link"),
    steps: steps.map(([step, ms]) => step + "@" + String(ms)),
  };
  await Promise.all([h.context.close(), p.context.close()]);
  return timeline;
}

try {
  report.desktop = await arrive("desktop");
  report.cpu4 = await arrive("cpu4", { cpu: 4 });
  report.slowStunArrival = await arrive("slowA", { arrivalStunMs: SLOW_MS });
  report.slowStunCoordinator = await arrive("slowC", { hostStunMs: SLOW_MS });
  for (const [name, run] of Object.entries(report)) {
    // Certified within 2 s of the link opening.
    assert.ok(
      run.linkToCertifiedMs <= 2000,
      `${name}: ${String(run.linkToCertifiedMs)} ms from link to certified`,
    );
  }
  // A 5 s lookup is not waited for, on either side.
  assert.ok(report.slowStunArrival.certifiedMs < SLOW_MS - 1000);
  assert.ok(report.slowStunCoordinator.certifiedMs < SLOW_MS - 1000);
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.log(JSON.stringify(report, null, 2));
  throw error;
} finally {
  for (const server of servers) server.close();
  await harness.close();
}
