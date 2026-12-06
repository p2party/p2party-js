/**
 * A direct link on one network, with Chromium as shipped: each page hides
 * its local addresses behind mDNS names (no loopback candidates, no lookup
 * server). Two browser contexts, a room of two, a member invited by hand:
 *
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomMdns.browser.mjs
 *
 * The relay check (iceObservation.ts throughRelay) runs on every link that
 * may not use a relay, at once and then after 5, 15 and 35 s. Its
 * peer-reflexive rule calls a link relayed when the other end reaches this
 * browser from an address it never named; Chromium shows no address for a
 * peer-reflexive remote at all. Here the member's checks reach the
 * coordinator before the coordinator has the member's candidates, which
 * the member named by mDNS name: the coordinator's selected remote is
 * peer-reflexive. Measured, where both ends resolve the other's names
 * (`resolved`) and where only the member does (`one-way`): whether the link
 * came up and stayed, and each end's selected pair as it connected.
 * MDNS_RUNS (default 3) repeats each. This is a measurement: it reports and
 * does not assert, while the rule's answer for this case is open.
 */
import process from "node:process";
import { invite, openHarness, ready } from "./roomHarness.mjs";

const runs = Number(process.env.MDNS_RUNS ?? 3);
const harness = await openHarness({ mdns: true });

async function run(mode, n) {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, {
    resolves: mode === "resolved",
  });
  const member = await harness.newPeer(id, "Member", false, true, {});
  const started = performance.now();
  const invited = await invite(host, member).then(
    () => "admitted",
    (error) => String(error?.message ?? error),
  );
  const linked =
    invited === "admitted" &&
    (await ready([host, member], { timeout: 30_000 }).then(
      () => true,
      () => false,
    ));
  const readyMs = linked ? Math.round(performance.now() - started) : null;
  // Past the checks at 0, 5, 15 and 35 s.
  let drops = 0;
  let wasUp = linked;
  const watched = performance.now();
  while (linked && performance.now() - watched < 40_000) {
    const up = (
      await Promise.all(
        [host, member].map((peer) =>
          peer.p.evaluate(() => window.current?.connected.length ?? 0),
        ),
      )
    ).every((count) => count > 0);
    if (wasUp && !up) drops++;
    wasUp = up;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  const result = {
    mode,
    run: n,
    invited,
    readyMs,
    drops,
    host: await host.p.evaluate(() => window.pairs),
    member: await member.p.evaluate(() => window.pairs),
  };
  await Promise.all([host.context.close(), member.context.close()]);
  return result;
}

const report = [];
try {
  for (const mode of ["resolved", "one-way"])
    for (let n = 1; n <= runs; n++) {
      const result = await run(mode, n);
      report.push(result);
      console.error(JSON.stringify(result));
    }
  console.log(JSON.stringify(report, null, 2));
} finally {
  await harness.close();
}
