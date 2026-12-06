/* global Bun */
/**
 * Every import map a README shows, loaded in Chromium from release
 * tarballs as the CDN would serve them:
 *
 *   P2PARTY_CDN_TARBALLS=/folder/with/the/tarballs \
 *   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
 *     bun --no-env-file tests/browser/importMaps.browser.mjs [--dry-run]
 *
 * The folder holds p2party-<package>-<version>.tgz (with its .sha512) of
 * each package the CDN serves; `--dry-run` reads the tarballs of a dry run.
 * A local server on a port above 5000 (P2PARTY_CDN_PORT, 55810 by default)
 * serves each runtime file of lib/ under <package>@<version>/, with the
 * content type the CDN upload sets (scripts/releaseTarball.mjs), and the
 * browser's requests to https://cdn.p2party.com/ are answered from it:
 * nothing leaves the machine, and any other request fails the check.
 *
 * Each page is the README's example as written, then a module that imports
 * every entry the README documents (the package's modules and JSON modules;
 * for the repository's README, what its example imports) and, where the map
 * reaches @p2party/crypto, makes a key pair, which loads the WebAssembly
 * under the SHA-512 compiled into crypto.mjs. A page error, a failed or
 * refused request, or an entry that does not load fails the check.
 */
import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import {
  importMapsIn,
  importsOf,
  moduleEntries,
} from "../../scripts/importMaps.mjs";
import { CDN_ORIGIN } from "../../scripts/releaseNames.mjs";
import { readReleaseTarball } from "../../scripts/releaseTarball.mjs";

const root = path.resolve(import.meta.dir, "../..");
const folder = process.env.P2PARTY_CDN_TARBALLS;
assert.ok(folder, "P2PARTY_CDN_TARBALLS names the folder of the tarballs");
const port = Number(process.env.P2PARTY_CDN_PORT ?? 55810);
assert.ok(Number.isSafeInteger(port) && port > 5000, "a port above 5000");
const SERVED = ["crypto", "protocol", "session", "net", "rendezvous", "rooms"];

// The CDN, from the tarballs: <package>@<version>/<file> → its bytes.
const files = new Map();
const extracted = {};
for (const short of SERVED) {
  const tarball = readdirSync(folder).find((file) =>
    new RegExp(`^p2party-${short}-[0-9][^/]*\\.tgz$`, "u").test(file),
  );
  assert.ok(tarball, `${folder} holds the tarball of @p2party/${short}`);
  const release = readReleaseTarball(path.join(folder, tarball));
  for (const asset of release.assets) files.set(asset.key, asset);
  extracted[short] = release;
  console.log(`${tarball}: ${release.assets.length} files`);
}

const pages = new Map();
const server = Bun.serve({
  port,
  hostname: "127.0.0.1",
  fetch(request) {
    const { pathname } = new URL(request.url);
    const page = pages.get(pathname);
    if (page)
      return new Response(page, {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    const asset = files.get(decodeURIComponent(pathname.slice(1)));
    if (!asset) return new Response("not on the CDN", { status: 404 });
    return new Response(asset.bytes, {
      headers: {
        "content-type": asset.contentType,
        "access-control-allow-origin": "*",
      },
    });
  },
});
const local = `http://127.0.0.1:${server.port}`;

// The entries a README documents, from the released manifests.
const roots = {};
const manifests = mkdtempSync(path.join(tmpdir(), "p2party-import-maps-"));
for (const [short, { manifest }] of Object.entries(extracted)) {
  roots[short] = path.join(manifests, short);
  mkdirSync(roots[short]);
  writeFileSync(
    path.join(roots[short], "package.json"),
    JSON.stringify(manifest),
  );
}
const readmes = [
  ...SERVED.map((short) => ({
    file: `packages/${short}/README.md`,
    entries: moduleEntries(short, roots),
  })),
  { file: "README.md" },
];
rmSync(manifests, { recursive: true, force: true });

const { chromium } = await import(
  process.env.PLAYWRIGHT_MODULE ?? "playwright"
);
const browser = await chromium.launch();
let failed = false;
try {
  for (const { file, entries } of readmes) {
    const text = await Bun.file(path.join(root, file)).text();
    const examples = importMapsIn(text);
    assert.ok(examples.length > 0, `${file} shows an import map`);
    for (const [index, { html, imports, scripts }] of examples.entries()) {
      const label = `${file}, import map ${index + 1}`;
      const wanted =
        entries ??
        scripts.flatMap((code) =>
          [...importsOf(code)].filter((name) => name.startsWith("@p2party/")),
        );
      const probe = `
        const entries = ${JSON.stringify(wanted)};
        const loaded = [];
        try {
          for (const name of entries) {
            const module = name.endsWith(".json")
              ? await import(name, { with: { type: "json" } })
              : await import(name);
            loaded.push([name, Object.keys(module).length]);
          }
          let wasm = false;
          if (${JSON.stringify("@p2party/crypto" in imports)}) {
            const { newKeyPair } = await import("@p2party/crypto");
            const pair = await newKeyPair();
            wasm = pair.publicKey.length === 32;
          }
          window.result = { loaded, wasm };
        } catch (error) {
          window.result = { error: String(error?.stack ?? error) };
        }`;
      const page = `/readme-${pages.size}.html`;
      pages.set(
        page,
        `<!doctype html>\n<meta charset="utf-8" />\n<title>${label}</title>\n${html}\n<script type="module">${probe}</script>\n`,
      );
      const context = await browser.newContext();
      const problems = [];
      const served = [];
      await context.route("**/*", async (route) => {
        const url = route.request().url();
        if (url.startsWith(`${CDN_ORIGIN}/`)) {
          const response = await route.fetch({
            url: `${local}/${url.slice(CDN_ORIGIN.length + 1)}`,
          });
          served.push(url);
          if (response.status() !== 200)
            problems.push(`${url}: ${response.status()} from the CDN`);
          return route.fulfill({ response });
        }
        if (url.startsWith(`${local}/`) || url.startsWith("blob:"))
          return route.continue();
        problems.push(`the page asked for ${url}`);
        return route.abort();
      });
      const tab = await context.newPage();
      tab.on("pageerror", (error) => problems.push(`page error: ${error}`));
      tab.on("console", (message) => {
        if (message.type() === "error")
          problems.push(`console: ${message.text()}`);
      });
      tab.on("requestfailed", (request) =>
        problems.push(
          `${request.url()} failed: ${request.failure()?.errorText}`,
        ),
      );
      await tab.goto(`${local}${page}`);
      await tab.waitForFunction(() => window.result, null, { timeout: 30_000 });
      await tab.waitForLoadState("networkidle");
      const result = await tab.evaluate(() => window.result);
      await context.close();
      if (result.error) problems.push(result.error);
      if ("@p2party/crypto" in imports && !result.wasm)
        problems.push("the WebAssembly did not load");
      if (problems.length > 0) {
        failed = true;
        console.error(`${label}: FAILED\n  ${problems.join("\n  ")}`);
      } else
        console.log(
          `${label}: ${result.loaded.length} entries loaded (${wanted.join(", ")}), ${served.length} files from the CDN${result.wasm ? ", WebAssembly verified" : ""}`,
        );
    }
  }
} finally {
  await browser.close();
  server.stop(true);
}
if (failed) process.exit(1);
console.log("Every README's import map loads in Chromium.");
