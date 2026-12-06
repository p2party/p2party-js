import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { once } from "node:events";
import process from "node:process";
import { pathToFileURL } from "node:url";

const [bundle, wasmPath, ...flags] = process.argv.slice(2);
if (!bundle || !wasmPath)
  throw Error("Supply localTrial.mjs from build.sh and its release WASM");
const option = (name) =>
  flags.find((flag) => flag.startsWith("--" + name + "="))?.split("=")[1];
const windowList = option("windows")?.split(",").map(Number);
const fractions = (option("phases") ?? "0.1,0.4,0.75,0.1,0.4,0.75")
  .split(",")
  .map(Number);
const deadlineMs = Number(option("deadline-ms") ?? 80000);
if (
  windowList?.some((w) => !Number.isSafeInteger(w) || w < 1) ||
  fractions.some((f) => !Number.isFinite(f) || f < 0 || f >= 1) ||
  !Number.isSafeInteger(deadlineMs) ||
  deadlineMs <= 0
)
  throw Error("Invalid timing settings");
const { chromium } = await import(
  process.env.P2PARTY_PLAYWRIGHT
    ? pathToFileURL(process.env.P2PARTY_PLAYWRIGHT).href
    : "playwright"
);
const routes = new Map([
  ["/", ["text/html", "<!doctype html><title>Local discovery timing</title>"]],
  ["/trial.mjs", ["text/javascript", await readFile(bundle)]],
  ["/crypto.wasm", ["application/wasm", await readFile(wasmPath)]],
]);
const server = createServer((request, response) => {
  const route = routes.get(request.url);
  if (!route) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { "content-type": route[0] }).end(route[1]);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
let browser;
try {
  browser = await chromium.launch();
  const profiles = windowList?.map((windowMs) => ({
    windowMs,
    deliveryProfile: option("profile") ?? "experimental-early-read-v1",
  })) ?? [
    { deliveryProfile: "pinned", windowMs: 4000 },
    { deliveryProfile: "experimental-critical-later-v1", windowMs: 2000 },
  ];
  for (const [pair, fraction] of fractions.entries()) {
    for (const profile of pair % 2 ? [...profiles].reverse() : profiles) {
      const page = await browser.newPage();
      try {
        await page.goto("http://127.0.0.1:" + server.address().port);
        const result = await page.evaluate(
          async ({ profile, fraction, deadlineMs }) => {
            const { runBrowserTrial } = await import("/trial.mjs");
            const wasm = await (await fetch("/crypto.wasm")).arrayBuffer();
            const { deliveryProfile, windowMs } = profile;
            const target = Math.round(fraction * windowMs);
            const delay =
              (windowMs + target - (Date.now() % windowMs)) % windowMs;
            await new Promise((resolve) => setTimeout(resolve, delay));
            const startPhaseMs = Date.now() % windowMs;
            const signal = AbortSignal.timeout(deadlineMs);
            let lastStep = "starting";
            const timedOut = new Promise((_, reject) =>
              signal.addEventListener("abort", () => reject(signal.reason), {
                once: true,
              }),
            );
            const started = performance.now();
            try {
              const result = await Promise.race([
                runBrowserTrial(
                  wasm,
                  signal,
                  (step) => {
                    lastStep = step;
                  },
                  { deliveryProfile, deliveryWindowMs: BigInt(windowMs) },
                ),
                timedOut,
              ]);
              return { ok: true, startPhaseMs, ...result };
            } catch (error) {
              return {
                ok: false,
                startPhaseMs,
                lastStep,
                error: error.name,
                milliseconds: Math.round(performance.now() - started),
              };
            }
          },
          { profile, fraction, deadlineMs },
        );
        console.log(
          JSON.stringify({ pair: pair + 1, fraction, ...profile, ...result }),
        );
      } finally {
        await page.close();
      }
    }
  }
} finally {
  try {
    await browser?.close();
  } finally {
    server.close();
  }
}
