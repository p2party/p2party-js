/**
 * What a room of three puts on the wire for texts and a file.
 *
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomBytes.browser.mjs [--direct] \
 *     [--fake-envelopes]
 *
 * H founds the room and coordinates, A sends, C receives. By default C keeps
 * to the coordinator (`allowDirect: false`), so A's records reach C through
 * H; with `--direct` all three link directly. Once the room is ready and has
 * idled 4 s, A sends 20 texts of 39 bytes, then a 1 MiB random file. Each
 * window ends 4 s after both recipients hold everything. The report is JSON:
 * what each page sent, to whom and in which group records, and the derived
 * bytes per recipient per text, per directed link per text, and the sender's
 * upload for the file.
 */
import assert from "node:assert/strict";
import process from "node:process";
import {
  call,
  invite,
  openHarness,
  ready,
  sentBetween,
  snapshot,
  state,
} from "./roomHarness.mjs";

const direct = process.argv.includes("--direct");
// The test stand-in for the SDK envelopes, padded to the real record sizes.
const fakeEnvelopes = process.argv.includes("--fake-envelopes");
const TEXTS = 20;
const FILE_BYTES = 1024 * 1024;
const IDLE_MS = 4000;

const harness = await openHarness();
let deadline;
try {
  const result = await Promise.race([
    measure(),
    new Promise((_, reject) => {
      deadline = setTimeout(
        () => reject(new Error("The bytes scenario timed out.")),
        210_000,
      );
    }),
  ]);
  console.log(JSON.stringify(result, null, 2));
} finally {
  clearTimeout(deadline);
  await harness.close();
}

async function measure() {
  const groupId = crypto.randomUUID().replaceAll("-", "");
  const options = { fakeEnvelopes };
  const h = await harness.newPeer(groupId, "Coordinator", true, true, options);
  const a = await harness.newPeer(groupId, "Sender", false, true, options);
  const c = await harness.newPeer(
    groupId,
    direct ? "Also direct" : "Behind",
    false,
    direct,
    options,
  );
  const peers = [h, a, c];
  const names = ["H", "A", "C"];
  const roles = Object.fromEntries(
    peers.map((peer, i) => [peer.card.identity, names[i]]),
  );
  const byRole = (values) =>
    Object.fromEntries(values.map((value, i) => [names[i], value]));

  await invite(h, a);
  await ready([h, a]);
  await invite(h, c);
  await ready(peers, { connected: direct ? 2 : 1 });
  const states = await Promise.all(peers.map(state));
  if (!direct) {
    // C holds one link, to H, and reaches A only through it.
    assert.equal(states[2].connected, 1, "C linked beyond the coordinator.");
    assert.equal(states[1].connected, 1, "A linked to C directly.");
  }

  const idleStart = await snapshot(peers);
  await a.p.waitForTimeout(IDLE_MS);
  const textStart = await snapshot(peers);

  const texts = Array.from(
    { length: TEXTS },
    (_, i) => "bytes/" + String(i).padStart(2, "0") + "/" + "x".repeat(30),
  );
  const textBytes = new TextEncoder().encode(texts[0]).length;
  let started = performance.now();
  for (const text of texts) await call(a, "send", text);
  for (const to of [h, c])
    await to.p.waitForFunction(
      (texts) => texts.every((t) => window.chat.some((m) => m.text === t)),
      texts,
      { timeout: 30_000 },
    );
  const textDelivered = performance.now() - started;
  await a.p.waitForTimeout(IDLE_MS);
  const textEnd = await snapshot(peers);

  started = performance.now();
  const sent = await a.p.evaluate(async (size) => {
    const bytes = new Uint8Array(size);
    for (let i = 0; i < size; i += 65536)
      crypto.getRandomValues(bytes.subarray(i, Math.min(size, i + 65536)));
    const digest = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-512", bytes)),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    await window.room.sendFile(
      new File([bytes], "bytes.bin"),
      new AbortController().signal,
      () => {},
    );
    return digest;
  }, FILE_BYTES);
  for (const to of [h, c]) {
    await to.p.waitForFunction(
      () => window.files.some((f) => f.name === "bytes.bin"),
      null,
      { timeout: 60_000 },
    );
    const file = await to.p.evaluate(() =>
      window.files.find((f) => f.name === "bytes.bin"),
    );
    assert.equal(file.size, FILE_BYTES);
    assert.equal(file.sha512, sent, "A recipient's file differs.");
  }
  const fileDelivered = performance.now() - started;
  await a.p.waitForTimeout(IDLE_MS);
  const fileEnd = await snapshot(peers);

  const errors = await Promise.all(
    peers.map((p) => p.p.evaluate(() => window.errors)),
  );
  assert.deepEqual(harness.strays, [], "A page left the harness.");

  const idle = sentBetween(idleStart, textStart, roles);
  const textWindow = sentBetween(textStart, textEnd, roles);
  const fileWindow = sentBetween(textEnd, fileEnd, roles);
  const total = (span) => span.reduce((n, page) => n + page.sent, 0);
  const perLink = (span, divisor) =>
    Object.fromEntries(
      span.flatMap((page, i) =>
        Object.entries(page.to).map(([to, counter]) => [
          names[i] + "->" + to,
          round(counter.sent / divisor),
        ]),
      ),
    );
  const round = (n) => Math.round(n * 10) / 10;
  return {
    mode: direct ? "direct" : "behind",
    envelopes: fakeEnvelopes ? "test stand-in" : "sdk",
    links: byRole(textStart.map((page) => page.links)),
    states: byRole(states),
    idle: { ms: IDLE_MS, total: total(idle), pages: byRole(idle) },
    texts: {
      count: TEXTS,
      textBytes,
      deliveredMs: Math.round(textDelivered),
      total: total(textWindow),
      perRecipientPerText: round(total(textWindow) / (TEXTS * 2)),
      perLinkPerText: perLink(textWindow, TEXTS),
      // Where C is behind H, each text crosses A->H, then H->C.
      ...(!direct && {
        perHopPerText: {
          "A->H": round((textWindow[1].to.H?.sent ?? 0) / TEXTS),
          "H->C": round((textWindow[0].to.C?.sent ?? 0) / TEXTS),
        },
      }),
      pages: byRole(textWindow),
    },
    file: {
      bytes: FILE_BYTES,
      deliveredMs: Math.round(fileDelivered),
      total: total(fileWindow),
      senderUpload: fileWindow[1].sent,
      senderUploadPerFileByte: Number(
        (fileWindow[1].sent / FILE_BYTES).toFixed(4),
      ),
      perLink: perLink(fileWindow, 1),
      pages: byRole(fileWindow),
    },
    errors: byRole(errors),
  };
}
