import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

// SEC-SDK-9(a): only the CDN global build (index.min.js) publishes the API as
// `window.p2party`. The ESM and CommonJS builds an application bundles leave
// the page's globals alone, so a script on the embedding page cannot pick the
// store, and the identity and room capabilities in it, off `window`.
//
// This builds the package roots with the repository's own rollup.config.ts
// into a temporary directory. The worker bundle is a stub: what is checked is
// the root bundles' text, not the worker.

const projectRoot = fileURLToPath(new URL("../../", import.meta.url));
let outDir: string;
let build: ReturnType<typeof spawnSync>;

// An assignment to p2party on window, globalThis or self, dotted or bracketed.
const GLOBAL_ASSIGNMENT =
  /(?:window|globalThis|self)\s*(?:\.\s*p2party|\[\s*["'`]p2party["'`]\s*\])\s*=(?!=)/;

beforeAll(() => {
  outDir = mkdtempSync(path.join(tmpdir(), "p2party-global-build-"));
  writeFileSync(path.join(outDir, "db.worker.js"), "/* stub worker */\n");
  build = spawnSync(
    process.execPath.endsWith("bun") ? "node" : process.execPath,
    [
      path.join(projectRoot, "node_modules/rollup/dist/bin/rollup"),
      "--config",
      "rollup.config.ts",
      "--configPlugin",
      "typescript",
      "--silent",
    ],
    {
      cwd: projectRoot,
      env: {
        ...process.env,
        P2PARTY_OUTPUT_DIR: outDir,
        P2PARTY_ANALYZE: "false",
        NODE_ENV: "development",
      },
      encoding: "utf-8",
      timeout: 240_000,
    },
  );
}, 250_000);

afterAll(() => {
  rmSync(outDir, { recursive: true, force: true });
});

const output = (name: string): string =>
  readFileSync(path.join(outDir, name), "utf-8");

describe("only the CDN global build publishes window.p2party", () => {
  test("the build succeeds", () => {
    expect(build.error).toBeUndefined();
    expect(build.status).toBe(0);
  });

  test("the ESM bundle assigns no p2party global", () => {
    expect(GLOBAL_ASSIGNMENT.test(output("index.mjs"))).toBe(false);
  });

  test("the CommonJS bundle assigns no p2party global", () => {
    expect(GLOBAL_ASSIGNMENT.test(output("index.js"))).toBe(false);
  });

  test("the CDN global build does", () => {
    expect(output("index.min.js")).toContain("window.p2party=");
  });

  test("the pattern recognises the assignment the ESM bundle used to carry", () => {
    expect(GLOBAL_ASSIGNMENT.test("  window.p2party = p2party;")).toBe(true);
    expect(GLOBAL_ASSIGNMENT.test('globalThis["p2party"]=x')).toBe(true);
    expect(GLOBAL_ASSIGNMENT.test("if (window.p2party === x)")).toBe(false);
  });
});
