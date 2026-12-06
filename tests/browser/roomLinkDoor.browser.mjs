/**
 * The door of an invitation link, in browsers, against a signaling server
 * that speaks protocol 8 (p2party-server):
 *
 *   P2PARTY_DOOR_SIGNAL=ws://127.0.0.1:55612/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomLinkDoor.browser.mjs
 *
 * The coordinator makes a reusable invitation link whose introductions run
 * at one operator; while the link is live it holds the link's door at that
 * operator's signal instance, with no switch. A guest opens the link with
 * `joinByLink`. The harness lets no page reach the link's stores, so the
 * private introduction fails, and the guest is admitted through the link's
 * door with nothing typed and nothing asked. Measured: Join to certified,
 * on desktop and with 4x CPU throttling, and with stores that never answer
 * (the door then starts after the introduction's 6 s head start), and
 * with the directory shaped as production's: the link's hosted stores at an
 * origin with no signal role, the operator's signaling at another, one key
 * for both (0.24.0-room.7; before, the guest looked for the door twice and
 * never knocked). Then the link is revoked: a guest
 * with the old link finds no door. A guest whose first link to the room is
 * cut as it is added knocks again and returns to the same seat. A member
 * opened without a door service learns the link from the room and keeps the
 * link's operator out of its lookup servers: with no signed directory to
 * name that operator's hosts, it uses none (R1).
 */
import assert from "node:assert/strict";
import process from "node:process";
import {
  cut,
  invite,
  knockWindow,
  openHarness,
  ready,
} from "./roomHarness.mjs";

const signal = process.env.P2PARTY_DOOR_SIGNAL ?? "ws://127.0.0.1:55601/ws";
const operatorKey = "ed25519." + "A".repeat(43);
const otherKey = "ed25519." + "B".repeat(43);
const door = {
  instances: [
    {
      origin: "https://door-a.test",
      operator: { key: operatorKey },
      roles: { signal: { url: signal } },
    },
    // Another operator's instance: a link's door is never looked for here.
    {
      origin: "https://door-b.test",
      operator: { key: otherKey },
      roles: { signal: { url: "ws://127.0.0.1:9/ws" } },
    },
  ],
};
const operators = [
  {
    name: "Door A",
    origin: "https://door-a.test",
    store: "https://store.door-a.test",
    key: operatorKey,
  },
  {
    name: "Door B",
    origin: "https://door-b.test",
    store: "https://store.door-b.test",
    key: otherKey,
  },
];
/** A link whose introductions run at the operators above. */
const operatorLink = { door, service: { kind: "operators", operators } };
/** As production lists its operator: the link's hosted stores at an origin
 * with no signal role, its signaling at another, one key for both. */
const productionLink = {
  door: {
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
      door.instances[1],
    ],
  },
  service: undefined,
};
const harness = await openHarness();
const report = {};
const wait = (peer, predicate, arg, timeout = 60_000) =>
  peer.p.waitForFunction(predicate, arg, { timeout });

/** A room whose coordinator made a reusable link and holds its door;
 * `before` brings members in first. */
async function linkedRoom(before, shape = operatorLink) {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, {
    door: shape.door,
  });
  const members = (await before?.(id, host)) ?? [];
  const link = await host.p.evaluate(async (service) => {
    const api = await import("/room.js");
    const room = window.room;
    const { anchor, head } = room.invitationOrigin();
    const entry = await api.protectGroupEntry(
      {
        ...api.newGroupEntry(room.groupId, room.view().host, false),
        ...(service ? { service } : {}),
      },
      anchor,
      head,
      undefined,
      true,
    );
    await room.setIntroduction(api.introductionContact(entry));
    return api.groupEntryLink(entry);
  }, shape.service);
  await wait(host, () => window.current?.linkDoor?.holding === true);
  return { id, host, members, hash: new URL(link).hash };
}

/** A guest that opens the link. */
const guestOf = (id, hash, options = {}) =>
  harness.newPeer(id, "Guest", false, true, {
    door: (options.shape ?? operatorLink).door,
    link: { hash, groupId: id, patienceMs: options.patienceMs },
    cpu: options.cpu,
    cut: options.cut,
    stall: options.stall,
  });

async function entered(guest) {
  await wait(guest, () => window.entry || window.entryError, undefined, 90_000);
  return guest.p.evaluate(() => ({
    entry: window.entry,
    error: window.entryError,
    detail: window.entryDetail,
    path: window.path,
    steps: window.steps,
  }));
}

/** Join to certified through the link's door. */
async function arrive(name, cpu, stall = false, shape = operatorLink) {
  const { id, host, hash } = await linkedRoom(undefined, shape);
  const guest = await guestOf(id, hash, { cpu, stall, shape });
  const result = await entered(guest);
  // A knock the server turned away waits out the server's budget (see
  // knockWindow): such a run measures that wait, not the join.
  assert.ok(
    guest.sockets.every((s) => !s.received.includes("doorBusy")),
    `${name}: the server turned a knock away as busy`,
  );
  assert.equal(result.entry, "admitted", String(result.detail));
  assert.equal(result.path, "link-door");
  guest.card = await guest.p.evaluate(() => window.room.contact);
  await ready([host, guest]);
  const steps = result.steps;
  const start = steps[0]?.[1] ?? 0;
  const at = (step) => steps.find(([s]) => s === step)?.[1] - start;
  const timeline = {
    introductionFailedMs: at("finding"),
    sessionMs: at("confirming"),
    linkMs: at("link"),
    certifiedMs: at("ready"),
    linkToCertifiedMs: at("ready") - at("link"),
    steps: steps.map(([step, ms]) => step + "@" + String(ms - start)),
  };
  // R1: the guest reached only the link's operator.
  const sockets = guest.sockets.map((s) => s.url);
  assert.ok(sockets.every((url) => url === signal));
  await Promise.all([host.context.close(), guest.context.close()]);
  return { name, ...timeline };
}

/** A revoked link has no door: the guest gives up when its patience ends. */
async function revoked() {
  const { id, host, hash } = await linkedRoom();
  await host.p.evaluate(() => window.room.setIntroduction(null));
  await wait(host, () => !window.current?.linkDoor);
  const guest = await guestOf(id, hash, { patienceMs: 3000 });
  const result = await entered(guest);
  assert.equal(result.entry, undefined);
  assert.equal(result.error, "DoorAbsent");
  await Promise.all([host.context.close(), guest.context.close()]);
  return { error: result.error };
}

/** The link to the room is cut as the guest is added; it knocks again and
 * returns to the seat it has. */
async function cutAtAdd() {
  const { id, host, hash } = await linkedRoom();
  await cut(host, "candidate", "commit", "add");
  const guest = await guestOf(id, hash);
  const result = await entered(guest);
  assert.equal(result.entry, "admitted", String(result.detail));
  assert.equal(await host.p.evaluate(() => window.cuts), 1);
  guest.card = await guest.p.evaluate(() => window.room.contact);
  await ready([host, guest], { timeout: 60_000 });
  const adds = await host.p.evaluate(
    () =>
      window.room
        .checkpoint()
        .chain.certificates.filter((c) => c.proposal.type === "add").length,
  );
  assert.equal(adds, 1);
  await Promise.all([host.context.close(), guest.context.close()]);
  return { recovered: true, path: result.path };
}

/** R1 for a member opened without `door`: the room's link names its
 * operator, so the member uses no lookup server once it knows the link. */
async function withoutDoor() {
  const {
    host,
    members: [member],
  } = await linkedRoom(async (id, host) => {
    const member = await harness.newPeer(id, "Member", false, true, {
      useStun: true,
    });
    await invite(host, member);
    await ready([host, member]);
    return [member];
  });
  const lookup = await member.p.evaluate(() =>
    window.room.filterLookup(["stun:127.0.0.1:3478", "stun:localhost:3478"]),
  );
  assert.deepEqual(lookup, []);
  await Promise.all([host.context.close(), member.context.close()]);
  return { lookup };
}

try {
  await knockWindow(signal);
  report.withoutDoor = await withoutDoor();
  report.desktop = await arrive("desktop");
  report.production = await arrive(
    "production",
    undefined,
    false,
    productionLink,
  );
  report.cpu4 = await arrive("cpu4", 4);
  // Stores that never answer: the door is tried after the introduction's
  // head start (LINK_PRIVATE_MS).
  report.slowStores = await arrive("slowStores", undefined, true);
  assert.ok(report.slowStores.introductionFailedMs >= 6000);
  report.revoked = await revoked();
  report.cutAtAdd = await cutAtAdd();
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.log(JSON.stringify(report, null, 2));
  throw error;
} finally {
  await harness.close();
}
