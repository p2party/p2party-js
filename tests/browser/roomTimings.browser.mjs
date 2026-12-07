// Two fresh Chromium contexts per trial, with the invitation and reply
// passed between them by the harness. All data travels over loopback WebRTC.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { invite, openHarness, ready } from "./roomHarness.mjs";

const harness = await openHarness();
const body = new Uint8Array(1024 * 1024).fill(37);
const expected = createHash("sha512").update(body).digest("hex");
try {
  console.log(
    JSON.stringify({
      chromium: harness.browser.version(),
      fileBytes: body.length,
    }),
  );
  for (let i = 0; i <= 10; i++) {
    const id = randomUUID().replaceAll("-", "");
    const host = await harness.newPeer(id, "Host", true);
    const guest = await harness.newPeer(id, "Guest");
    try {
      const start = performance.now();
      await invite(host, guest);
      await ready([host, guest]);
      const joinMs = performance.now() - start;
      const text = "hello from the other peer";
      const sent = await host.p.evaluate(async (value) => {
        const at = Date.now();
        await window.room.send(value);
        return at;
      }, text);
      const delivered = await guest.p.waitForFunction(
        (value) => window.chat.find((m) => m.text === value)?.at,
        text,
      );
      const textMs = (await delivered.jsonValue()) - sent;
      const fileStart = performance.now();
      await host.p.evaluate(async (size) => {
        const data = new Uint8Array(size).fill(37);
        await window.room.sendFile(
          new File([data], "sample.bin"),
          new AbortController().signal,
          () => {},
        );
      }, body.length);
      const file = await guest.p.waitForFunction(
        () => window.files.find((f) => f.name === "sample.bin"),
        undefined,
        { polling: 10 },
      );
      const result = await file.jsonValue();
      assert.equal(result.size, body.length);
      assert.equal(result.sha512, expected);
      console.log(
        JSON.stringify({
          trial: i,
          warmup: i === 0,
          joinMs: Number(joinMs.toFixed(1)),
          textMs,
          fileMs: Number((performance.now() - fileStart).toFixed(1)),
        }),
      );
    } finally {
      await Promise.all([host.context.close(), guest.context.close()]);
    }
  }
  assert.deepEqual(harness.strays, []);
} finally {
  await harness.close();
}
