/**
 * R1 as D26 states it, in browsers, against a local p2party-server with the
 * signal and introduce roles (its two stores stand in for the hosted ones):
 *
 *   P2PARTY_STORES=http://127.0.0.1:55814 \
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55812/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomLookup.browser.mjs
 *
 * The room's link runs its introductions at the stores of one operator,
 * which also holds the link's door and runs a lookup (STUN) server. A
 * browser that reached that operator for this room keeps its lookup server:
 * the coordinator, which serves the link at the operator's stores, and a
 * guest that came in by the link. A member that came in through a member
 * (an invitation carried by hand) never reached it, and keeps it out. Both
 * shapes of the signed directory: one origin for every role of the
 * operator (production), and one origin for each role (split).
 */
import assert from "node:assert/strict";
import process from "node:process";
import { invite, openHarness, ready } from "./roomHarness.mjs";

const stores = process.env.P2PARTY_STORES ?? "http://127.0.0.1:55814";
const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55812/ws";
const harness = await openHarness({ stores });

// The pilot's first hosted store (tests/rooms/fixtures): the link's
// introductions run there, so its directory entry names the operator.
const storeOrigin = "https://validator-1.p2party.com";
const operator = { key: "ed25519." + "P".repeat(43) };
const ours = "stun:stun.p2party.test:3478";
const theirs = "stun:stun.other.test:3478";
const other = {
  origin: "https://other.test",
  operator: { key: "ed25519." + "O".repeat(43) },
  roles: { lookup: { urls: [theirs] } },
};
const shapes = {
  production: [
    {
      origin: storeOrigin,
      operator,
      roles: { signal: { url: signal }, lookup: { urls: [ours] } },
    },
    other,
  ],
  split: [
    { origin: storeOrigin, operator, roles: {} },
    {
      origin: "https://signal.p2party.test",
      operator,
      roles: { signal: { url: signal } },
    },
    {
      origin: "https://stun.p2party.test",
      operator,
      roles: { lookup: { urls: [ours] } },
    },
    other,
  ],
};

/** The lookup servers a page's room lets its links use, once settled. */
async function lookupOf(peer, expected) {
  try {
    await peer.p.waitForFunction(
      ({ urls, expected }) =>
        JSON.stringify(window.room.filterLookup(urls)) ===
        JSON.stringify(expected),
      { urls: [ours, theirs], expected },
      { timeout: 30_000 },
    );
  } catch (error) {
    const got = await peer.p.evaluate(
      (urls) => window.room.filterLookup(urls),
      [ours, theirs],
    );
    throw new Error(
      `${peer.name}: lookup ${JSON.stringify(got)}, not ${JSON.stringify(expected)}`,
      { cause: error },
    );
  }
  return expected;
}

async function shape(name, instances) {
  const door = { instances };
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, {
    recovery: true,
    door,
  });
  host.name = "Host";
  // An invitation carried by hand, before the room has a link (a room with
  // one admits only through it): the member reaches no operator.
  const member = await harness.newPeer(id, "Member", false, true, {
    recovery: true,
    door,
  });
  member.name = "Member";
  await invite(host, member);
  await ready([host, member], { timeout: 60_000 });
  const link = await host.p.evaluate(() => window.hostLink());
  const guest = await harness.newPeer(id, "Guest", false, true, {
    recovery: true,
    door,
    link: { hash: new URL(link).hash, groupId: id },
  });
  guest.name = "Guest";
  await guest.p.waitForFunction(
    () => window.entry || window.entryError,
    undefined,
    { timeout: 90_000 },
  );
  const [entry, path, detail] = await guest.p.evaluate(() => [
    window.entry,
    window.path,
    window.entryDetail,
  ]);
  assert.equal(entry, "admitted", String(detail));
  guest.card = await guest.p.evaluate(() => window.room.contact);
  await ready([host, member, guest], { timeout: 60_000 });
  const result = {
    guestPath: path,
    coordinator: await lookupOf(host, [ours, theirs]),
    guest: await lookupOf(guest, [ours, theirs]),
    member: await lookupOf(member, [theirs]),
  };
  for (const peer of [host, guest, member]) await peer.context.close();
  return { name, ...result };
}

const report = [];
try {
  for (const [name, instances] of Object.entries(shapes))
    report.push(await shape(name, instances));
  console.log(JSON.stringify(report, null, 2));
} finally {
  await harness.close();
}
