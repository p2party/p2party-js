// Run from the SDK after building lib/, against a disposable loopback
// signaling worker. Both browser profiles and their synthetic room are fresh.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { loadavg } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pw from "../../../../p2party.com/node_modules/playwright-core/index.js";

const endpoint = new URL(process.argv[2] ?? "ws://127.0.0.1:5987/ws");
if (
  endpoint.protocol !== "ws:" ||
  endpoint.hostname !== "127.0.0.1" ||
  Number(endpoint.port) <= 5000 ||
  endpoint.port === "5432"
)
  throw Error(
    "Supply a disposable signaling endpoint on loopback above port 5000",
  );
const bundle = await Bun.build({
  entrypoints: [fileURLToPath(new URL("./page.mjs", import.meta.url))],
  target: "browser",
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  minify: true,
});
if (!bundle.success)
  throw new AggregateError(bundle.logs, "Could not bundle chat fixture");
const script = await bundle.outputs[0].text();
const previous = process.argv[3];
let setupScript;
if (previous) {
  const setup = await Bun.build({
    entrypoints: [fileURLToPath(new URL("./setup.mjs", import.meta.url))],
    target: "browser",
    define: {
      "process.env.P2PARTY_LOCAL_WASM": '"false"',
      "process.env.P2PARTY_VERSION": '"local-benchmark"',
      "process.env.NODE_ENV": '"production"',
    },
    plugins: [
      {
        name: "previous-sdk",
        setup(build) {
          build.onResolve({ filter: /^previous-wasm-loader$/ }, () => ({
            path: resolve(previous, "src/cryptography/wasmLoader.ts"),
          }));
        },
      },
    ],
  });
  if (!setup.success)
    throw new AggregateError(setup.logs, "Could not bundle setup benchmark");
  setupScript = await setup.outputs[0].text();
}
const wasm = readFileSync(
  new URL("../../../lib/libcrypto.wasm", import.meta.url),
);
const html =
  '<!doctype html><meta charset="utf-8"><title>Chat transport test</title><script type="module" src="/chat.js"></script>';
let fetches = 0;
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    switch (new URL(request.url).pathname) {
      case "/":
        return new Response(html, { headers: { "Content-Type": "text/html" } });
      case "/chat.js":
        return new Response(script, {
          headers: { "Content-Type": "text/javascript" },
        });
      case "/setup.js":
        return new Response(setupScript, {
          status: setupScript ? 200 : 404,
          headers: { "Content-Type": "text/javascript" },
        });
      case "/crypto.wasm":
        fetches++;
        return new Response(wasm, {
          headers: {
            "Content-Type": "application/wasm",
            "Cache-Control": "no-store",
          },
        });
      default:
        return new Response(null, { status: 404 });
    }
  },
});
const browsers = [];
const room = randomBytes(32).toString("hex");
try {
  const pages = [];
  for (let i = 0; i < 2; i++) {
    const browser = await pw.chromium.launch({
      args: [
        "--disable-features=WebRtcHideLocalIpsWithMdns",
        "--use-mock-keychain",
        "--password-store=basic",
      ],
    });
    browsers.push(browser);
    const page = await browser.newPage();
    await page.route("**/*", (route) =>
      new URL(route.request().url()).hostname === "127.0.0.1"
        ? route.continue()
        : route.abort(),
    );
    await page.addInitScript(() => {
      window.memoriesCreated = 0;
      window.instances = [];
      const NativeInstance = WebAssembly.Instance;
      WebAssembly.Instance = class extends NativeInstance {
        constructor(...args) {
          super(...args);
          window.instances.push(new WeakRef(this));
        }
      };
      const NativeMemory = WebAssembly.Memory;
      WebAssembly.Memory = class extends NativeMemory {
        constructor(...args) {
          super(...args);
          window.memoriesCreated++;
        }
      };
    });
    await page.goto(server.url.href);
    await page.waitForFunction(() => !!window.chatTest);
    pages.push(page);
  }
  await Promise.all(
    pages.map((page) =>
      page.evaluate(
        ([r, url]) => window.chatTest.connect(r, url),
        [room, endpoint.href],
      ),
    ),
  );
  for (const page of pages) {
    await page.waitForFunction((r) => window.chatTest.ready(r), room, {
      timeout: 45000,
    });
    await page.evaluate((r) => window.chatTest.join(r), room);
  }
  const sender = pages[0];
  const before = await sender.evaluate(() => window.memoriesCreated);
  for (const [count, parallel] of [
    [80, false],
    [64, true],
    [70, true],
    [80, true],
  ]) {
    const outcomes = await sender.evaluate(
      async ([r, n, burst]) => {
        const labels = Array.from(
          { length: n },
          (_, i) => "memory check " + crypto.randomUUID() + " " + i,
        );
        const send = (label) => window.chatTest.send(r, label);
        if (burst) {
          const firstPass = await Promise.all(labels.map(send));
          let retried = 0;
          for (let i = 0; i < n; i++) {
            // Refusal at the durable outbox's 32-message limit occurs before
            // staging or delivery. Only that explicit refusal is safe to retry.
            if (
              firstPass[i]?.includes("Durable outbox storage budget exhausted")
            ) {
              retried++;
              firstPass[i] = await send(labels[i]);
            }
          }
          return { results: firstPass, retried };
        }
        const results = [];
        for (const label of labels) results.push(await send(label));
        return { results, retried: 0 };
      },
      [room, count, parallel],
    );
    const errors = [...new Set(outcomes.results.filter(Boolean))];
    const delivered = outcomes.results.filter(
      (result) => result === null,
    ).length;
    const created = await sender.evaluate(() => window.memoriesCreated);
    assert.ok(
      created - before <= 4,
      "Send path exceeded its four-memory limit",
    );
    console.log(
      JSON.stringify({
        count,
        parallel,
        delivered,
        admissionRetries: outcomes.retried,
        errors,
        newSendMemories: created - before,
      }),
    );
    assert.equal(delivered, count, errors.join(", "));
  }
  assert.equal(fetches, 2, "Expected one verified WASM fetch per page");
  const peer = await sender.evaluate((r) => window.chatTest.peers(r)[0], room);
  await browsers[1].close();
  await sender.waitForFunction((r) => !window.chatTest.peers(r).length, room, {
    timeout: 45000,
  });
  const offlineStart = await sender.evaluate(() => window.instances.length);
  await sender.evaluate(
    ([r, p]) => window.chatTest.selectOfflinePeer(r, p),
    [room, peer],
  );
  for (let i = 0; i < 8; i++) {
    const reason = await sender.evaluate(
      (r) => window.chatTest.send(r, "offline " + crypto.randomUUID()),
      room,
    );
    assert.equal(reason, "not-connected");
  }
  const cdp = await sender.context().newCDPSession(sender);
  await cdp.send("HeapProfiler.collectGarbage");
  const retained = await sender.evaluate(
    (start) => ({
      deliveryErrors: window.chatTest.heldDeliveryErrors(),
      nativeInstancesCreated: window.instances.length - start,
      nativeInstancesRetained: window.instances
        .slice(start)
        .filter((ref) => ref.deref()).length,
      sendHeaps: window.memoriesCreated,
    }),
    offlineStart,
  );
  console.log(JSON.stringify(retained));
  assert.equal(retained.deliveryErrors, 8);
  assert.ok(retained.nativeInstancesCreated >= 16);
  assert.equal(retained.nativeInstancesRetained, 0);
  assert.ok(retained.sendHeaps - before <= 4);
  if (setupScript) {
    const page = await browsers[0].newPage();
    await page.goto(server.url.href);
    const loadBefore = loadavg();
    const samples = await page.evaluate(async () => {
      await import("/setup.js");
      return window.compareSetup();
    });
    const median = (values) => {
      const sorted = values.toSorted((a, b) => a - b);
      return (sorted[14] + sorted[15]) / 2;
    };
    console.log(
      JSON.stringify({
        setupSamples: samples.before.length,
        medianSetupMsBefore: median(samples.before),
        medianSetupMsAfter: median(samples.after),
        loadBefore,
        loadAfter: loadavg(),
      }),
    );
  }
} finally {
  await Promise.allSettled(browsers.map((browser) => browser.close()));
  await server.stop(true);
}
