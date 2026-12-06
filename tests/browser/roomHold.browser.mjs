/* global Bun */
/**
 * The harness's `hold` (roomHarness.mjs `holdMessages`), in Chromium: a
 * held channel delivers every message `hold` ms late and in the order it
 * came. Needs no server:
 *
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomHold.browser.mjs
 *
 * Two connections in one page over loopback; bursts of numbered messages on
 * an ordered channel, as a room link's records come. Until 0.24.0-room.8 the
 * hold gave each message a timer of its own, and a timer's delay is a whole
 * number of milliseconds: two messages less than 1 ms apart could swap. The
 * room's control lane refuses a record out of order, and roomWordsReload
 * failed so about once in ten runs (ControlRecordOutOfOrder).
 */
import assert from "node:assert/strict";
import process from "node:process";
import { holdMessages } from "./roomHarness.mjs";

const HOLD_MS = 300;
const TRIALS = Number(process.env.HOLD_TRIALS ?? 20);
const { chromium } = await import(
  process.env.PLAYWRIGHT_MODULE ?? "playwright"
);
const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch: () =>
    new Response("<!doctype html><title>hold</title>", {
      headers: { "content-type": "text/html" },
    }),
});
const browser = await chromium.launch({
  args: [
    "--disable-features=WebRtcHideLocalIpsWithMdns",
    "--allow-loopback-in-peer-connection",
  ],
});
try {
  const page = await browser.newPage();
  await page.goto(server.url.href);
  // The harness's own function, as its init script installs it.
  await page.addScriptTag({
    content: `window.holdMessages = ${holdMessages};`,
  });
  const trials = await page.evaluate(
    async ({ hold, trials }) => {
      async function pair() {
        const a = new RTCPeerConnection(),
          b = new RTCPeerConnection();
        a.onicecandidate = ({ candidate }) =>
          candidate && b.addIceCandidate(candidate);
        b.onicecandidate = ({ candidate }) =>
          candidate && a.addIceCandidate(candidate);
        const sender = a.createDataChannel("held");
        const arrived = new Promise(
          (resolve) => (b.ondatachannel = ({ channel }) => resolve(channel)),
        );
        await a.setLocalDescription();
        await b.setRemoteDescription(a.localDescription);
        await b.setLocalDescription();
        await a.setRemoteDescription(b.localDescription);
        const receiver = await arrived;
        if (sender.readyState !== "open")
          await new Promise((resolve) => (sender.onopen = resolve));
        return { a, b, sender, receiver };
      }
      const results = [];
      for (let trial = 0; trial < trials; trial++) {
        const { a, b, sender, receiver } = await pair();
        window.holdMessages(receiver, hold);
        const sent = new Map();
        const got = [];
        receiver.addEventListener("message", ({ data }) =>
          got.push([Number(data), performance.now()]),
        );
        for (let n = 0; n < 200; n++) {
          sent.set(n, performance.now());
          sender.send(String(n));
          if (n % 5 === 4) await new Promise((r) => setTimeout(r, 0));
        }
        const end = performance.now() + 5000;
        while (got.length < 200 && performance.now() < end)
          await new Promise((r) => setTimeout(r, 20));
        let swapped = 0;
        for (let i = 1; i < got.length; i++)
          if (got[i][0] < got[i - 1][0]) swapped++;
        results.push({
          received: got.length,
          swapped,
          // Every message is held at least `hold` ms after it was sent.
          earliest: Math.min(...got.map(([n, at]) => at - sent.get(n))),
        });
        a.close();
        b.close();
      }
      return results;
    },
    { hold: HOLD_MS, trials: TRIALS },
  );
  const report = {
    trials: trials.length,
    swapped: trials.reduce((sum, t) => sum + t.swapped, 0),
    trialsWithSwaps: trials.filter((t) => t.swapped).length,
    earliestMs: Math.round(Math.min(...trials.map((t) => t.earliest))),
  };
  console.log(JSON.stringify(report));
  assert.ok(trials.every((t) => t.received === 200));
  assert.equal(report.swapped, 0);
  assert.ok(report.earliestMs >= HOLD_MS - 1, String(report.earliestMs));
} finally {
  await browser.close();
  await server.stop(true);
}
