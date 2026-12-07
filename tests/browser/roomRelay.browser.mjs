/**
 * The relay fallback of a member that entered through an operator's door,
 * in browsers, against an operator that runs a relay:
 *
 *   P2PARTY_RELAY_SIGNAL=ws://127.0.0.1:55613/ws \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomRelay.browser.mjs
 *
 * The operator is p2party-server with the signal and relay roles; its grants
 * name a TURN server on loopback (coturn, with `--lt-cred-mech` and a user
 * database the test fills: P2PARTY_TURN_USERDB, P2PARTY_TURNADMIN). A guest whose network lets
 * nothing through but a relay (`relayOnly`) opens an invitation link: its
 * first direct attempt fails. A grant carries the ICE exchange for a new
 * direct connection. With direct traffic still blocked, the next grant
 * carries the eligible room link. It delivers a text and a file both ways. The
 * guest keeps its door socket while it depends on the relay, and returns the
 * grant and closes the socket when the link ends. A guest that connects
 * directly asks for nothing and closes its socket at once. A member that
 * joined privately is never given a relay, and reaches the relayed member
 * through the coordinator.
 *
 * Run this file with --full-loss against a fresh operator to test a complete
 * disconnection. That scenario consumes a grant. The regular suite exercises
 * all four grants a single source can receive in a rolling hour.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import process from "node:process";
import { call, invite, openHarness, ready } from "./roomHarness.mjs";

const signal = process.env.P2PARTY_RELAY_SIGNAL ?? "ws://127.0.0.1:55613/ws";
const operatorKey = "ed25519." + "A".repeat(43);
const otherKey = "ed25519." + "B".repeat(43);
const origin = "https://door-a.test";
const door = {
  instances: [
    {
      origin,
      operator: { key: operatorKey },
      roles: { signal: { url: signal } },
    },
    // The link's second operator: its door is never looked for here.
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
    origin,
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
const FILE_BYTES = 64 * 1024;
// The operator's grants carry HMAC-SHA512 passwords, which its own coturn
// build checks (p2party-server deploy/coturn). A stock coturn checks only
// HMAC-SHA1 ones: here each grant is added to its user database as it is
// issued, so that the browser's TURN client authenticates as in production.
const turnUsers = process.env.P2PARTY_TURN_USERDB;
const turnadmin = process.env.P2PARTY_TURNADMIN ?? "turnadmin";
const learnUser = (urls, username, credential) => {
  if (!turnUsers) return;
  execFileSync(turnadmin, [
    "-a",
    "-b",
    turnUsers,
    "-u",
    username,
    "-r",
    new URL(urls[0].replace(/^turns?:/, "turn://")).hostname,
    "-p",
    credential,
  ]);
};
const learnGrant = (grant) =>
  learnUser(grant.urls, grant.username, grant.credential);
// On one machine, a relay on loopback cannot send to the LAN address a
// coordinator's browser offers. The coordinator's page gets a loopback
// address on the same TURN server, as a stand-in for the routable address
// it has in production; the SDK's own use of the relay is unchanged.
const hostTurn = {
  urls: [process.env.P2PARTY_TURN_URL ?? "turn:127.0.0.1:55620?transport=udp"],
  username: "coordinator-stand-in",
  credential: crypto.randomUUID(),
};
learnUser(hostTurn.urls, hostTurn.username, hostTurn.credential);
const harness = await openHarness();
const report = {};
const wait = (peer, predicate, arg, timeout = 60_000) =>
  peer.p.waitForFunction(predicate, arg, { timeout });

/** A room whose coordinator made a reusable link and holds its door, with
 * `others` members invited privately first. */
async function linkedRoom({ others = 0, recovery = false } = {}) {
  const id = crypto.randomUUID().replaceAll("-", "");
  const host = await harness.newPeer(id, "Host", true, true, {
    door,
    turn: hostTurn,
    recovery,
    recoveryOperators: recovery ? operators : undefined,
  });
  const members = [host];
  // A private member's invitation carries no relay candidate: it would
  // refuse one. The stand-in address returns for the link's door.
  await host.p.evaluate(() => (window.testTurn = undefined));
  for (let i = 0; i < others; i++) {
    const member = await harness.newPeer(id, "Private " + (i + 1));
    await invite(host, member);
    members.push(member);
    await ready(members);
  }
  await host.p.evaluate((turn) => (window.testTurn = turn), hostTurn);
  const link = await host.p.evaluate(
    async ({ operators, recovery }) => {
      const api = await import("/room.js");
      const room = window.room;
      const { anchor, head } = room.invitationOrigin();
      const entry = await api.protectGroupEntry(
        {
          ...api.newGroupEntry(room.groupId, room.view().host, recovery),
          service: { kind: "operators", operators },
        },
        anchor,
        head,
        undefined,
        true,
      );
      await room.setIntroduction(api.introductionContact(entry));
      return api.groupEntryLink(entry);
    },
    { operators, recovery },
  );
  await wait(host, () => window.current?.linkDoor?.holding === true);
  return { id, host, members, hash: new URL(link).hash };
}

/** A guest that opens the link and is admitted through its door. */
async function arrive(id, hash, { relayOnly = false, recovery = false } = {}) {
  const started = performance.now();
  const guest = await harness.newPeer(id, "Guest", false, true, {
    door,
    link: { hash, groupId: id },
    relayOnly,
    recovery,
    recoveryOperators: recovery ? operators : undefined,
    onRelayGrant: learnGrant,
  });
  await wait(guest, () => window.entry || window.entryError, undefined, 90_000);
  const entry = await guest.p.evaluate(() => ({
    entry: window.entry,
    detail: window.entryDetail,
    path: window.path,
    retries: window.steps.filter(([step]) => step === "retrying").length,
    steps: window.steps,
    errors: window.errors,
    turn: window.pcs.map((p) => p.turn),
  }));
  assert.equal(
    entry.entry,
    "admitted",
    String(entry.detail) +
      JSON.stringify([entry.steps, entry.turn, guest.sockets]),
  );
  assert.equal(entry.path, "link-door");
  guest.card = await guest.p.evaluate(() => window.room.contact);
  return { guest, retries: entry.retries, started };
}

/** The frames the operator sent on the guest's door sockets, and whether
 * each is closed. */
const doorSockets = (guest) =>
  guest.sockets
    .filter((s) => s.url === signal)
    .map((s) => ({ closed: s.closed, received: s.received }));

async function exchange(from, to, label) {
  await call(from, "send", label);
  await wait(to, (text) => window.chat.some((m) => m.text === text), label);
}

async function sendFile(from, to) {
  const sent = await from.p.evaluate(async (size) => {
    const bytes = crypto.getRandomValues(new Uint8Array(size));
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-512", bytes),
    ).toHex();
    await window.room.sendFile(
      new File([bytes], "relayed.bin"),
      new AbortController().signal,
      () => {},
    );
    return digest;
  }, FILE_BYTES);
  await wait(to, () => window.files.some((f) => f.name === "relayed.bin"));
  const file = await to.p.evaluate(() =>
    window.files.find((f) => f.name === "relayed.bin"),
  );
  assert.equal(file.size, FILE_BYTES);
  assert.equal(file.sha512, sent);
}

/** Direct is blocked: the guest enters over the operator's relay. */
async function relayed() {
  const { id, host, hash } = await linkedRoom();
  const { guest, retries, started } = await arrive(id, hash, {
    relayOnly: true,
  });
  await ready([host, guest], { timeout: 60_000 });
  const certifiedMs = Math.round(performance.now() - started);
  await wait(guest, (o) => window.current?.operatorRelay === o, origin);
  const paths = await guest.p.evaluate(() =>
    window.selectedPaths({ turnOnly: true }),
  );
  assert.ok(
    paths.some((path) => path.includes("relay")),
    JSON.stringify(paths),
  );
  // The guest keeps the socket it holds the grant over.
  const held = doorSockets(guest);
  assert.ok(
    held.some(
      (s) =>
        s.received.includes("relay-grant") &&
        s.received.includes("relay-return"),
    ),
    "The temporary ICE grant was returned before content delivery.",
  );
  assert.ok(
    held.some((s) => !s.closed && s.received.includes("relay-grant")),
    JSON.stringify(held),
  );
  await exchange(guest, host, "over the relay, from the guest");
  await exchange(host, guest, "over the relay, from the coordinator");
  await sendFile(guest, host);
  await sendFile(host, guest);
  // The guest's network now allows direct candidates. The SDK must exchange
  // fresh ICE on the open connection and return its grant with both peers live.
  const directAllowedAt = performance.now();
  await guest.p.evaluate(() => {
    const active = window.pcs.filter(
      ({ pc, turn }) => turn && pc.connectionState === "connected",
    );
    if (active.length !== 1) throw Error("Expected one active room relay.");
    const { pc } = active[0];
    pc.setConfiguration({
      ...pc.getConfiguration(),
      iceTransportPolicy: "all",
    });
  });
  await wait(guest, () => !window.current?.operatorRelay, undefined, 45_000);
  const upgraded = await guest.p.evaluate(() =>
    window.selectedPaths({ turnOnly: true }),
  );
  assert.ok(
    upgraded.some(
      (pair) =>
        pair.length === 2 && pair.every((type) => type && type !== "relay"),
    ),
    JSON.stringify(upgraded),
  );
  await exchange(guest, host, "direct again, from the guest");
  await exchange(host, guest, "direct again, from the coordinator");
  for (let i = 0; i < 100; i++) {
    const sockets = doorSockets(guest);
    if (sockets.every((s) => s.closed)) break;
    await guest.p.waitForTimeout(100);
  }
  const directConfirmedMs = Math.round(performance.now() - directAllowedAt);
  const after = doorSockets(guest);
  assert.ok(
    after.every((s) => s.closed),
    JSON.stringify(after),
  );
  assert.ok(
    after
      .filter((s) => s.received.includes("relay-grant"))
      .every((s) => s.received.includes("relay-return")),
    JSON.stringify(after),
  );
  await Promise.all([host.context.close(), guest.context.close()]);
  return {
    retries,
    certifiedMs,
    paths,
    upgraded,
    directConfirmedMs,
    fileBytes: FILE_BYTES,
  };
}

/** Direct works: no grant is asked for, and the socket closes at once. */
async function direct() {
  const { id, host, hash } = await linkedRoom();
  const { guest, retries } = await arrive(id, hash);
  await ready([host, guest], { timeout: 60_000 });
  await guest.p.waitForTimeout(1000);
  const sockets = doorSockets(guest);
  assert.ok(
    sockets.every((s) => s.closed),
    JSON.stringify(sockets),
  );
  assert.ok(sockets.every((s) => !s.received.includes("relay-grant")));
  assert.equal(
    await guest.p.evaluate(() => window.pcs.some((p) => p.turn)),
    false,
  );
  assert.equal(
    await guest.p.evaluate(() => window.current.operatorRelay),
    undefined,
  );
  await Promise.all([host.context.close(), guest.context.close()]);
  return { retries, turn: false };
}

/** A member that joined privately is never given a relay: it reaches the
 * relayed member through the coordinator. */
async function privateMember() {
  const { id, host, members, hash } = await linkedRoom({ others: 1 });
  const [, member] = members;
  const { guest } = await arrive(id, hash, { relayOnly: true });
  await ready([host, member, guest], { timeout: 60_000 });
  await wait(guest, (o) => window.current?.operatorRelay === o, origin);
  await exchange(member, guest, "privately, to the relayed guest");
  await exchange(
    guest,
    member,
    "from the relayed guest, to the private member",
  );
  const relayOffered = await member.p.evaluate(() =>
    window.pcs.some((p) => p.turn),
  );
  assert.equal(relayOffered, false);
  // Only the guest receives TURN credentials, once for its ICE exchange
  // and once for the eligible fallback to its coordinator.
  const guestTurn = await guest.p.evaluate(
    () => window.pcs.filter((p) => p.turn).length,
  );
  assert.equal(guestTurn, 2);
  for (const peer of [host, member, guest]) await peer.context.close();
  return { privateRelay: relayOffered, guestTurnConnections: guestTurn };
}

/** All old channels are gone. Only a frame received over the separate ICE
 * channel allows new direct candidates through the guest's simulated network. */
async function fullLoss() {
  const { id, host, hash } = await linkedRoom({ recovery: true });
  const { guest } = await arrive(id, hash, { recovery: true });
  await ready([host, guest], { timeout: 60_000 });
  await exchange(host, guest, "original room connection");

  await guest.p.evaluate(() => {
    window.blockLinks = true;
    const make = RTCPeerConnection.prototype.createDataChannel;
    RTCPeerConnection.prototype.createDataChannel = function (label, ...args) {
      const channel = make.call(this, label, ...args);
      if (label === "p2party-room-ice-v1") {
        channel.addEventListener(
          "message",
          () => {
            window.signalingPaths = window.selectedPaths({ turnOnly: true });
            window.blockLinks = false;
          },
          { once: true },
        );
      }
      return channel;
    };
  });
  const started = performance.now();
  await Promise.all(
    [guest, host].map(({ p }) =>
      p.evaluate(() => {
        const active = window.pcs.filter(
          ({ pc }) => pc?.connectionState === "connected",
        );
        if (active.length !== 1)
          throw Error("Expected one original peer connection.");
        active[0].pc.close();
        active[0].pc.dispatchEvent(new Event("connectionstatechange"));
      }),
    ),
  );
  await wait(
    guest,
    () => window.current.canQueueText && !window.current.canSend,
  );
  const queued = "queued after complete connection loss";
  await guest.p.evaluate((text) => window.room.send(text, () => {}), queued);
  await wait(host, (text) => window.chat.some((m) => m.text === text), queued);
  const firstReceiptMs = Math.round(performance.now() - started);
  await exchange(host, guest, "reply on the restored direct connection");

  const signaling = await guest.p.evaluate(() => window.signalingPaths);
  assert.ok(
    signaling?.some((pair) => pair.includes("relay")),
    JSON.stringify(signaling),
  );
  const restored = await guest.p.evaluate(() => window.selectedPaths());
  assert.equal(restored.length, 1, JSON.stringify(restored));
  assert.ok(
    restored[0].every((type) => type && type !== "relay"),
    JSON.stringify(restored),
  );
  const grants = doorSockets(guest).filter((s) =>
    s.received.includes("relay-grant"),
  );
  assert.equal(grants.length, 1, JSON.stringify(grants));
  assert.ok(grants[0].received.includes("relay-return"));
  assert.equal(
    await host.p.evaluate(
      (text) => window.chat.filter((m) => m.text === text).length,
      queued,
    ),
    1,
  );
  await Promise.all([host.context.close(), guest.context.close()]);
  return { firstReceiptMs, signaling, restored, returnedGrants: grants.length };
}

try {
  if (process.argv.includes("--full-loss")) {
    report.fullLoss = await fullLoss();
  } else {
    report.relayed = await relayed();
    report.direct = await direct();
    report.privateMember = await privateMember();
  }
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.log(JSON.stringify(report, null, 2));
  throw error;
} finally {
  await harness.close();
}
