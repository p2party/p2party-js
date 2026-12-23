/**
 * Real room envelopes and reload vaults with two in-memory boards. The
 * recipient returns after the sender's document has gone away. In the
 * second case a volunteer has the only available copy.
 *
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/roomOfflineText.browser.mjs
 */
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { call, invite, openHarness, ready, state } from "./roomHarness.mjs";

const boards = [[], []];
async function setupContext(context) {
  // Playwright's bridge carries only the bytes of a cell or a public cursor.
  await context.exposeFunction("saveCell", (index, encoded) => {
    boards[index].push(encoded);
  });
  await context.exposeFunction("clearCell", (index, encoded) => {
    const proof = Buffer.from(encoded, "base64");
    assert.equal(proof.length, 32);
    const commitment = createHash("sha256").update(proof).digest();
    const board = boards[index];
    for (let i = 0; i < board.length; i++) {
      if (
        board[i] &&
        Buffer.from(board[i], "base64").subarray(0, 32).equals(commitment)
      )
        board[i] = null;
    }
  });
  await context.exposeFunction("getCells", (index, after) =>
    boards[index].slice(after, after + 32),
  );
  await context.addInitScript(() => {
    window.readAfter = [];
    window.alertTicket = crypto
      .getRandomValues(new Uint8Array(48))
      .toBase64({ alphabet: "base64url", omitPadding: true });
    window.alerts = [];
    let stored = 0;
    window.testTextAlerts = {
      ticket: async () => window.alertTicket,
      notify: async (ticket) => {
        window.alerts.push({ ticket, stored });
      },
    };
    window.testTextBoard = [0, 1].map((index) => ({
      origin: "https://validator-" + index + ".example",
      async post(cell, signal) {
        signal.throwIfAborted();
        await window.saveCell(index, cell.toBase64());
        stored++;
      },
      async ack(proof, signal) {
        signal.throwIfAborted();
        await window.clearCell(index, proof.toBase64());
        window.clears = (window.clears ?? 0) + 1;
      },
      async read(after, signal) {
        signal.throwIfAborted();
        const page = await window.getCells(index, Number(after));
        signal.throwIfAborted();
        window.readAfter[index] = Number(after);
        return page.flatMap((raw, i) =>
          raw === null
            ? []
            : [
                {
                  cursor: after + BigInt(i + 1),
                  cell: Uint8Array.fromBase64(raw),
                },
              ],
        );
      },
    }));
  });
}

const harness = await openHarness();
const wait = (peer, check, arg) =>
  peer.p.waitForFunction(check, arg, { timeout: 60_000 });
// Navigation runs the harness's pagehide handler and leaves a blank document.
// reload() later opens the same member's saved identity and vault.
async function suspend(peer) {
  await peer.p.goto(harness.origin + "/");
  assert.equal(await peer.p.evaluate(() => !!window.room), false);
}

async function exercise(withVolunteer) {
  const group = crypto.randomUUID().replaceAll("-", "");
  const options = { reload: true, setupContext };
  const helper =
    withVolunteer &&
    (await harness.newPeer(group, "Helper", true, true, {
      ...options,
      volunteerTexts: true,
    }));
  const sender = await harness.newPeer(group, "Sender", !helper, true, options);
  const reader = await harness.newPeer(group, "Reader", false, true, options);
  peers.push(sender, reader);
  if (helper) {
    peers.push(helper);
    await invite(helper, sender);
    await ready([helper, sender]);
  }
  await invite(helper || sender, reader);
  await ready(peers);
  await Promise.all(
    [sender, reader].map((peer, i) =>
      wait(
        peer,
        (id) => window.current.offlinePeers?.includes(id),
        peers[1 - i].card.identity,
      ),
    ),
  );
  const ticket = await reader.p.evaluate(() => window.alertTicket);
  assert.notEqual(await sender.p.evaluate(() => window.alertTicket), ticket);
  await call(sender, "send", "Live message");
  assert.deepEqual(boards, [[], []]);
  assert.deepEqual(await sender.p.evaluate(() => window.alerts), []);
  await suspend(reader);
  await wait(
    sender,
    (id) =>
      window.current.canQueueText && !window.current.reachable.includes(id),
    reader.card.identity,
  );
  const text = "offline text " + crypto.randomUUID();
  const id = await sender.p.evaluate(async (text) => {
    let queued;
    await window.room.send(text, (id) => (queued = id));
    return queued;
  }, text);
  assert.ok(id);
  await wait(
    sender,
    ({ id, recipient }) =>
      window.current.pendingTexts.some(
        (job) =>
          job.id === id &&
          job.waiting.includes(recipient) &&
          job.stored?.includes(recipient),
      ),
    { id, recipient: reader.card.identity },
  );
  if (helper)
    await wait(
      helper,
      async () => (await window.vault.list("text-copy")).length > 0,
    );
  assert.deepEqual(await sender.p.evaluate(() => window.alerts), [
    { ticket, stored: boards.length },
  ]);
  await suspend(sender);
  const [cells, replica] = boards;
  assert.ok(cells.length > 0);
  assert.deepEqual(replica, cells);
  for (const encoded of cells) {
    const bytes = Buffer.from(encoded, "base64");
    assert.ok(bytes.length >= 29 && bytes.length <= 524288);
    for (const secret of [
      group,
      id,
      text,
      ticket,
      sender.card.identity,
      reader.card.identity,
    ])
      assert.equal(bytes.includes(secret), false);
  }
  if (helper) {
    const copies = await helper.p.evaluate(async () =>
      (await window.vault.list("text-copy")).map(({ cell }) => cell.toBase64()),
    );
    assert.deepEqual(copies, cells);
    cells.length = replica.length = 0;
    assert.deepEqual(await reader.reload(), reader.card);
    await wait(helper, () => !window.current.connected.length);
    const offer = await call(helper, "createInvite", reader.card.identity);
    const reply = await call(
      reader,
      "answerInvite",
      offer,
      helper.card,
      undefined,
      true,
    );
    await call(helper, "acceptAnswer", reply, reader.card);
    await wait(reader, (id) => window.chat.some((m) => m.id === id), id);
    assert.ok(
      await helper.p.evaluate(() => window.kinds["group-text-copy"]?.count),
    );
    assert.deepEqual(
      await reader.p.evaluate(() => window.chat.map((m) => m.text)),
      [text],
    );
    assert.deepEqual(boards, [[], []]);
    await wait(
      helper,
      async () => (await window.vault.list("text-copy")).length === 0,
    );
    return;
  }
  // Replay every cell under a fresh cursor. No peer can re-send over WebRTC.
  // A damaged record before the valid one must not stop the page.
  cells.push(...cells);
  const damaged = Buffer.from(cells[0], "base64");
  damaged[damaged.length - 1] ^= 1;
  cells.unshift(damaged.toString("base64"));
  const end = boards.map((board) => board.length);
  const replay = cells.at(-1);
  const started = performance.now();
  assert.deepEqual(await reader.reload(), reader.card);
  await wait(reader, (id) => window.chat.some((m) => m.id === id), id);
  await wait(
    reader,
    ([a, b]) => window.readAfter[0] >= a && window.readAfter[1] >= b,
    end,
  );
  console.log(
    "Reload to pickup (ms)",
    Math.round(performance.now() - started),
    "stored bytes",
    Buffer.from(replay, "base64").length,
  );
  assert.equal((await state(reader)).connected, 0);
  await wait(reader, () => window.clears >= 2);
  assert.ok(
    boards.every((board) => board.every((cell) => cell === null)),
    "The verified recipient cleared both boards while the sender was away",
  );
  const messages = await reader.p.evaluate(() =>
    window.chat.map(({ from, id, text }) => ({ from, id, text })),
  );
  assert.deepEqual(messages, [{ from: sender.card.identity, id, text }]);
  // A replay after another reload must also stay out of onMessage.
  await suspend(reader);
  cells.push(replay);
  assert.deepEqual(await reader.reload(), reader.card);
  await wait(reader, (end) => window.readAfter[0] >= end, cells.length);
  assert.deepEqual(await reader.p.evaluate(() => window.chat), []);
}

const peers = [];
try {
  for (const withVolunteer of [false, true]) {
    await exercise(withVolunteer);
    for (const peer of peers) await peer.context.close();
    peers.length = 0;
    for (const board of boards) board.length = 0;
  }
  assert.deepEqual(harness.strays, []);
  console.log(
    "The restored recipient received one text from two replicas and another through a volunteer.",
  );
} catch (error) {
  for (const peer of peers) console.error(peer.name, await state(peer));
  throw error;
} finally {
  await harness.close();
}
