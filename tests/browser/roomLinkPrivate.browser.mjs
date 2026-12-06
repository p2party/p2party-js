/**
 * An invitation link's private introduction, in browsers, against a local
 * p2party-server with the signal and introduce roles (its two stores stand in
 * for the hosted ones, as in roomReload) and a door signal server:
 *
 *   P2PARTY_STORES=http://127.0.0.1:55814 \
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55812/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomLinkPrivate.browser.mjs
 *
 * The coordinator makes the room's reusable link through the stores, holds
 * the link's door at the operator's signaling (listed as production lists
 * it: the stores' origin with no signal role, the signaling at another, one
 * key for both) and listens at the stores. A guest opens the link and the
 * introduction admits it inside the door's 6 s head start: the guest opens
 * no socket to the door, so the door's operator never sees that knock. The
 * coordinator's room of two then has its standby, prepared once the guest's
 * consent to direct links is in. A second guest that opens the link right
 * after is admitted by the introduction too: the coordinator went back to
 * listening at once, not after the standby's 15 s limit (0.24.0-room.8;
 * before, the standby was never prepared, the coordinator waited out that
 * limit before it said "joined" or served anyone else, and the guest
 * waited 3 s more for the word and knocked as well).
 *
 * Every page looks at its candidates only where the site does
 * (`useStun: "auto"`), and does so while the browsers meet: after its
 * introduction each side makes one connection, the room's link (before
 * 0.24.0-room.8, a scout's and then the link's, one after the other).
 *
 * LINK_RUNS (default 1) repeats the whole case.
 */
import assert from "node:assert/strict";
import process from "node:process";
import { openHarness, ready, state } from "./roomHarness.mjs";

const stores = process.env.P2PARTY_STORES ?? "http://127.0.0.1:55814";
const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55812/ws";
const runs = Number(process.env.LINK_RUNS ?? 1);
const operatorKey = "ed25519." + "A".repeat(43);
// The hosted stores' origin names the operator; its signaling is elsewhere.
const door = {
  instances: [
    {
      origin: "https://validator-1.p2party.com",
      operator: { key: operatorKey },
      roles: {},
    },
    {
      origin: "https://signaling.door-a.test",
      operator: { key: operatorKey },
      roles: { signal: { url: signal } },
    },
  ],
};
const harness = await openHarness({ stores });
const wait = (peer, predicate, arg, timeout = 60_000) =>
  peer.p.waitForFunction(predicate, arg, { timeout });

/** The connections a page made since its latest introduction ended. */
const madeSinceIntroduction = (peer) =>
  peer.p.evaluate(() => {
    const ended = window.steps
      .filter(([, , detail]) =>
        String(detail).startsWith("Secure connection ready"),
      )
      .at(-1)?.[1];
    return ended === undefined
      ? undefined
      : window.made.filter((at) => at >= ended).length;
  });

/** A guest that opens the link; resolves once it is in, with its timeline. */
async function guest(id, hash, name) {
  const peer = await harness.newPeer(id, name, false, true, {
    door,
    link: { hash, groupId: id },
    useStun: "auto",
  });
  await wait(peer, () => window.entry || window.entryError, undefined, 90_000);
  const result = await peer.p.evaluate(() => ({
    entry: window.entry,
    detail: window.entryDetail,
    path: window.path,
    steps: window.steps,
    at: Math.round(performance.now()),
  }));
  assert.equal(result.entry, "admitted", name + ": " + result.detail);
  peer.card = await peer.p.evaluate(() => window.room.contact);
  const start = result.steps[0]?.[1] ?? 0;
  return {
    peer,
    made: await madeSinceIntroduction(peer),
    path: result.path,
    admittedMs: result.at - start,
    steps: result.steps.map(
      ([step, ms, detail]) =>
        step + "@" + String(ms - start) + (detail ? " " + detail : ""),
    ),
    sockets: peer.sockets.map((socket) => socket.url),
  };
}

async function run() {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, {
    door,
    useStun: "auto",
  });
  const link = await host.p.evaluate(() => window.hostLink());
  await wait(host, () => window.current?.linkDoor?.holding === true);
  const hash = new URL(link).hash;

  const first = await guest(id, hash, "First");
  assert.equal(first.path, "introduction", JSON.stringify(first.steps));
  // The introduction admitted it before the door's head start ended.
  assert.ok(
    first.sockets.every((url) => url !== signal),
    "the first guest knocked: " + JSON.stringify(first),
  );
  await ready([host, first.peer]);
  // Each side looked at its candidates while they met.
  const made = { guest: first.made, host: await madeSinceIntroduction(host) };
  assert.deepEqual(made, { guest: 1, host: 1 });
  // A room of two: the coordinator's standby is the guest, and ready.
  const standby = Date.now();
  await wait(
    host,
    () => window.current?.standbyReady === true,
    undefined,
    5000,
  ).catch(async () => {
    const standby = await host.p.evaluate(() => window.current?.standby);
    throw Error(
      "No standby ready: " +
        JSON.stringify({ standby, ...(await state(host)) }),
    );
  });
  const standbyMs = Date.now() - standby;

  // Within the standby's 15 s limit of the first guest's admission.
  const second = await guest(id, hash, "Second");
  assert.equal(second.path, "introduction", JSON.stringify(second.steps));
  assert.ok(
    second.sockets.every((url) => url !== signal),
    "the second guest knocked: " + JSON.stringify(second),
  );
  await ready([host, first.peer, second.peer], { timeout: 30_000 });
  await Promise.all(
    [host, first.peer, second.peer].map((peer) => peer.context.close()),
  );
  return {
    madeAfterIntroduction: made,
    firstAdmittedMs: first.admittedMs,
    standbyAfterReadyMs: standbyMs,
    secondAdmittedMs: second.admittedMs,
    firstSteps: first.steps,
  };
}

const report = [];
try {
  for (let n = 0; n < runs; n++) report.push(await run());
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.log(JSON.stringify(report, null, 2));
  throw error;
} finally {
  await harness.close();
}
