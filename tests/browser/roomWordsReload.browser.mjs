/**
 * A reload during a join by words and PIN, as the site's one-room test makes
 * it: everything the arrival's first room link brings arrives 4 s late
 * (`hold`), and the page reloads while it is still joining. Against a local
 * p2party-server with the signal role (the door):
 *
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55812/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomWordsReload.browser.mjs
 *
 * Each case reports how long the arrival took to be in the room after the
 * reload, and when each step began on its page and on the coordinator's,
 * from the reload: `knock` reloads as soon as the page knocks, `opened`
 * once the room it was admitted to has opened, `answered` once it answered
 * the room's offer (mostly before its link to the coordinator is up). A
 * join without a reload (`none`) gives the time the hold alone costs.
 * WORDS_HOLD (default 4000), WORDS_RUNS (default 1) and WORDS_MOMENTS vary
 * it.
 */
import assert from "node:assert/strict";
import process from "node:process";
import { invite, openHarness, ready } from "./roomHarness.mjs";

const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55812/ws";
const hold = Number(process.env.WORDS_HOLD ?? 4000);
const runs = Number(process.env.WORDS_RUNS ?? 1);
const moments = (
  process.env.WORDS_MOMENTS ?? "none,knock,opened,answered"
).split(",");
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
const wait = (peer, check, arg, timeout = 120_000) =>
  peer.p.waitForFunction(check, arg, { timeout });
/** A page's steps from `from` on, in ms since `from`. */
const steps = (peer, from) =>
  peer.p.evaluate(
    (from) =>
      window.steps
        .filter(([, at]) => at >= from)
        .map(([step, at, detail]) =>
          [step, at - from, detail].filter((x) => x !== undefined).join(" "),
        ),
    from,
  );
const now = (peer) => peer.p.evaluate(() => Math.round(performance.now()));

async function room() {
  const groupId = crypto.randomUUID().replaceAll("-", "");
  const h = await harness.newPeer(groupId, "H", true, true, {
    door: { ...door, open: true },
  });
  await wait(h, () => window.current?.door?.holding === true);
  const words = await h.p.evaluate(() => ({
    name: window.current.door.name,
    words: window.current.door.words,
  }));
  const l = await harness.newPeer(groupId, "L", false, true, { door });
  await invite(h, l);
  await ready([h, l]);
  return { groupId, h, l, words };
}

/** The coordinator's peer connections from now on: when each changed state,
 * and when the room counted someone arriving or seated. */
const watchLinks = (peer) =>
  peer.p.evaluate(() => {
    const at = () => Math.round(performance.now());
    window.links = [];
    const Native = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends Native {
      constructor(...config) {
        super(...config);
        const n = window.links.length;
        window.links.push(["pc" + n + " new", at()]);
        this.addEventListener("connectionstatechange", () =>
          window.links.push(["pc" + n + " " + this.connectionState, at()]),
        );
      }
    };
    let last = "";
    setInterval(() => {
      const v = window.room?.view();
      const now = v
        ? `members ${v.members.length} arriving ${v.arriving?.length ?? 0}`
        : "";
      if (now !== last) window.links.push([now, at()]);
      last = now;
    }, 100);
  });

async function run(moment, n) {
  const { groupId, h, l, words } = await room();
  await watchLinks(h);
  const started = performance.now();
  const g = await harness.newPeer(groupId, "G", false, true, {
    door,
    arrive: words,
    hold,
    reload: true,
    vault: true,
  });
  let reloadAt = performance.now();
  let pageFrom = await now(g);
  let hostFrom = await now(h);
  if (moment !== "none") {
    if (moment === "knock") await wait(g, () => window.steps.length > 0);
    else if (moment === "answered")
      await wait(g, () => window.steps.some(([s]) => s === "joining"));
    else await wait(g, () => !!window.room);
    const before = await steps(g, 0);
    reloadAt = performance.now();
    hostFrom = await now(h);
    await g.reload();
    pageFrom = 0;
    g.before = before;
  }
  const inRoom = await wait(
    g,
    () =>
      window.current?.phase === "ready" &&
      window.current.canSend &&
      window.current.members.length === 3,
  ).then(
    () => true,
    () => false,
  );
  const result = {
    moment,
    run: n,
    in: inRoom,
    ms: Math.round(performance.now() - reloadAt),
    fromJoinMs: Math.round(performance.now() - started),
    before: g.before,
    arrival: await steps(g, pageFrom),
    errors: await g.p.evaluate(() => [
      window.entryError,
      window.entryDetail,
      ...window.errors,
    ]),
    coordinator: await steps(h, hostFrom),
    links: await h.p.evaluate(
      (from) =>
        window.links.map(([what, at]) => what + " " + String(at - from)),
      hostFrom,
    ),
  };
  for (const peer of [h, l, g]) await peer.context.close();
  return result;
}

const report = [];
try {
  for (let n = 1; n <= runs; n++)
    for (const moment of moments) {
      const result = await run(moment, n);
      report.push(result);
      console.error(
        `${result.in ? "in" : "OUT"} ${moment} #${n} ${result.ms} ms`,
      );
    }
  console.log(JSON.stringify(report, null, 2));
  for (const result of report) assert.ok(result.in, result.moment);
} finally {
  await harness.close();
}
