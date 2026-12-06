/**
 * A reload returns a member to its own seat, in browsers, against a local
 * p2party-server with the signal and introduce roles (its two stores stand
 * in for the hosted ones, as in the site's one-room harness):
 *
 *   P2PARTY_STORES=http://127.0.0.1:55814 \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomReload.browser.mjs
 *
 * The coordinator makes the room's reusable link through the stores and
 * listens at it; members come in by that link. Each page keeps its room
 * where a reload finds it (GroupReload) and hands it over on `pagehide`, as
 * the site does; after the reload it opens the room from the handoff and
 * calls `reconnect()`. In rooms of two and three, a plain member and the
 * coordinator reload right after joining, after a message, and while the
 * room adds someone. Each time the member is back in the same seat: every
 * member holds the same roster, nobody was added twice, no page was told
 * "seat-lost", and a message from the reloaded page reaches everyone.
 *
 * RELOAD_RUNS (default 1) repeats every case; RELOAD_CASES=member:2:joined
 * runs only the cases whose names start so.
 */
import assert from "node:assert/strict";
import process from "node:process";
import { call, openHarness, ready, state } from "./roomHarness.mjs";

const stores = process.env.P2PARTY_STORES ?? "http://127.0.0.1:55814";
const runs = Number(process.env.RELOAD_RUNS ?? 1);
const only = process.env.RELOAD_CASES?.split(",");
const sizes = (process.env.RELOAD_SIZES ?? "2,3").split(",").map(Number);
const harness = await openHarness({ stores });
const wait = (peer, predicate, arg, timeout = 60_000) =>
  peer.p.waitForFunction(predicate, arg, { timeout });
const reloadOptions = { recovery: true, reload: true };

/** A member that comes in by the room's link, through the stores. */
async function byLink(id, hash, name) {
  const guest = await harness.newPeer(id, name, false, true, {
    ...reloadOptions,
    vault: true,
    link: { hash, groupId: id },
  });
  await wait(
    guest,
    () => window.entry || window.entryError,
    undefined,
    90_000,
  ).catch(() => {});
  const entry = await guest.p.evaluate(() => [
    window.entry,
    window.entryDetail,
    window.steps.slice(-8),
  ]);
  assert.equal(entry[0], "admitted", name + ": " + JSON.stringify(entry));
  guest.card = await guest.p.evaluate(() => window.room.contact);
  return guest;
}

async function room(size) {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, reloadOptions);
  const link = await host.p.evaluate(() => window.hostLink());
  const hash = new URL(link).hash;
  const members = [host];
  for (let i = 1; i < size; i++) {
    members.push(await byLink(id, hash, "Member " + i));
    await ready(members, { timeout: 60_000 });
  }
  return { id, hash, host, members };
}

/** How often one page's certified chain added `of`, how often it kept
 * `of`'s seat as it went (a removal or a coordinator's handoff that keeps
 * the seat: the return is an add to that seat), and where `of` sits now. */
const roster = (peer, of) =>
  peer.p.evaluate((of) => {
    const { chain } = window.room.checkpoint();
    const view = window.room.view();
    let adds = 0,
      kept = 0;
    for (const { proposal: p } of chain.certificates) {
      if (p.type === "add" && p.grant.member.identity === of) adds++;
      if (p.retain && (p.type === "handoff" || p.departed === of)) kept++;
    }
    const seats = (list) => (list ?? []).filter((m) => m.identity === of);
    return {
      adds,
      kept,
      members: seats(view.members).length,
      away: seats(view.arriving).length + seats(view.paused).length,
    };
  }, of);

/** Back in its seat, or told it lost it, or neither within 90 s. */
async function settle(peer, count) {
  const stuck = await wait(
    peer,
    (count) =>
      window.errors.some((e) => /restore your place/u.test(e)) ||
      (window.current?.phase === "ready" &&
        window.current.canSend &&
        window.current.members.length === count &&
        window.current.reachable.length === count - 1 &&
        window.current.connected.length >= 1),
    count,
    90_000,
  ).then(
    () => false,
    () => true,
  );
  return peer.p.evaluate(
    (stuck) => ({
      lost: stuck || window.errors.some((e) => /restore your place/u.test(e)),
      stuck,
      errors: window.errors,
      steps: window.steps,
    }),
    stuck,
  );
}

/** One reload of `who` (`member` or `coordinator`) at `moment`. */
async function reloadCase(size, who, moment, run) {
  const label = `${who} ${size} ${moment} #${run}`;
  const { id, hash, host, members } = await room(size);
  const reloader = who === "coordinator" ? host : members.at(-1);
  const others = members.filter((m) => m !== reloader);
  // The room prepares its coordinator's successor after each join; a
  // coordinator that goes before then leaves nobody the room can hand to
  // (a limit, measured in 0.24.0-room.8). These cases reload a coordinator
  // whose room has its successor ready.
  let settledMs;
  if (reloader === host) {
    const from = performance.now();
    await wait(host, () => window.current?.standbyReady === true);
    settledMs = Math.round(performance.now() - from);
  }
  let arriving;
  if (moment === "message") {
    await call(reloader, "send", "before " + label);
    for (const peer of others)
      await wait(
        peer,
        (text) => window.chat.some((m) => m.text === text),
        "before " + label,
      );
  } else if (moment === "change") {
    // Someone comes in by the link while the page goes.
    arriving = byLink(id, hash, "Arriving");
    await wait(host, () => window.steps.some(([s]) => s === "host"));
  }
  const started = performance.now();
  const card = await reloader.reload();
  assert.deepEqual(card, reloader.card, label + ": another identity");
  const everyone = [...members];
  if (arriving) everyone.push(await arriving);
  const outcome = await settle(reloader, everyone.length);
  const ms = Math.round(performance.now() - started);
  const result = { label, ms, settledMs, lost: outcome.lost };
  if (outcome.lost) {
    result.steps = outcome.steps;
    result.errors = outcome.errors;
    result.stuck = outcome.stuck;
    result.others = await Promise.all(
      others.map(async (peer) => ({
        ...(await state(peer)),
        steps: await peer.p.evaluate(() => window.steps.slice(-12)),
      })),
    );
  } else {
    await ready(everyone, { timeout: 60_000 });
    // Back in its own seat: one seat, the one it had. A coordinator the
    // others replaced while it was gone kept its seat and returned to it.
    for (const peer of everyone) {
      const seat = await roster(peer, reloader.card.identity);
      assert.deepEqual(
        { ...seat, newSeats: seat.adds - seat.kept },
        {
          ...seat,
          members: 1,
          away: 0,
          newSeats: reloader === host ? 0 : 1,
        },
        label,
      );
    }
    await call(reloader, "send", "after " + label);
    for (const peer of everyone.filter((m) => m !== reloader))
      await wait(
        peer,
        (text) => window.chat.some((m) => m.text === text),
        "after " + label,
      );
  }
  for (const peer of everyone) await peer.context.close();
  return result;
}

const report = [];
try {
  for (let run = 1; run <= runs; run++)
    for (const size of sizes)
      for (const who of ["member", "coordinator"])
        for (const moment of ["joined", "message", "change"]) {
          const name = `${who}:${size}:${moment}`;
          if (only && !only.some((c) => name.startsWith(c))) continue;
          const result = await reloadCase(size, who, moment, run);
          report.push(result);
          console.error(
            (result.lost ? "LOST " : "ok ") +
              result.label +
              " " +
              result.ms +
              (result.settledMs === undefined
                ? ""
                : " (successor ready after " + result.settledMs + " ms)"),
          );
        }
  const lost = report.filter((r) => r.lost);
  console.log(JSON.stringify({ runs: report.length, lost }, null, 2));
  assert.equal(lost.length, 0, "A reload lost its seat.");
} finally {
  await harness.close();
}
