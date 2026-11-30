import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { once } from "node:events";
import process from "node:process";
import { pathToFileURL } from "node:url";

const [bundle, wasmPath] = process.argv.slice(2);
if (!bundle || !wasmPath)
  throw Error("Supply the browser bundle and its release WASM");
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
  const profiles = [
    { deliveryProfile: "pinned", windowMs: 4000 },
    { deliveryProfile: "experimental-critical-later-v1", windowMs: 2000 },
  ];
  for (const [pair, fraction] of [0.1, 0.4, 0.75, 0.1, 0.4, 0.75].entries()) {
    for (const profile of pair % 2 ? [...profiles].reverse() : profiles) {
      const page = await browser.newPage();
      try {
        await page.goto("http://127.0.0.1:" + server.address().port);
        const result = await page.evaluate(
          async ({ profile, fraction }) => {
            const { runBrowserTrial } = await import("/trial.mjs");
            const wasm = await (await fetch("/crypto.wasm")).arrayBuffer();
            const { deliveryProfile, windowMs } = profile;
            const target = Math.round(fraction * windowMs);
            const delay =
              (windowMs + target - (Date.now() % windowMs)) % windowMs;
            await new Promise((resolve) => setTimeout(resolve, delay));
            const startPhaseMs = Date.now() % windowMs;
            const result = await runBrowserTrial(
              wasm,
              AbortSignal.timeout(80000),
              () => {},
              {
                deliveryProfile,
                deliveryWindowMs: BigInt(windowMs),
              },
            );
            return { startPhaseMs, ...result };
          },
          { profile, fraction },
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
