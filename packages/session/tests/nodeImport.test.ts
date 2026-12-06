// The session's entries load in Node, where there is no Worker, no IndexedDB
// and no DOM. The database worker starts on the first database call, so
// importing the identity entry starts nothing, and that call rejects instead
// of throwing from the import.
import { afterAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import packageJson from "../package.json";

const ROOT = join(import.meta.dir, "..");
const ENTRIES = {
  identity: "src/identity.ts",
  session: "src/index.ts",
  contactVerifier: "src/contactVerifier.ts",
};

const NODE_MAJOR = Number(/\d+/u.exec(packageJson.engines.node)?.[0]);

const probe = `
const result = { node: process.versions.node, worker: typeof Worker };
const identity = await import("./identity.mjs");
result.identity = typeof identity.getIdentityBackupStatus;
result.default = "default" in identity;
result.firstCall = await identity.getIdentityBackupStatus().then(
  () => "resolved",
  (error) => error.name,
);
const session = await import("./index.mjs");
result.session = typeof session.createSession;
const verifier = await import("./contactVerifier.mjs");
result.verifier = Object.keys(verifier).length;
console.log(JSON.stringify(result));
`;

let dir: string | undefined;
afterAll(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
});

describe("Node import", () => {
  test(`the session, identity and contact-verifier entries load in Node ${NODE_MAJOR}`, async () => {
    dir = await mkdtemp(join(tmpdir(), "p2party-node-import-"));
    const build = await Bun.build({
      entrypoints: Object.values(ENTRIES).map((entry) => join(ROOT, entry)),
      outdir: dir,
      target: "node",
      format: "esm",
      splitting: true,
      naming: "[name].mjs",
      conditions: ["p2party-source"],
    });
    expect(build.logs).toEqual([]);
    expect(build.success).toBe(true);
    await writeFile(join(dir, "probe.mjs"), probe);

    const node = Bun.which("node");
    expect(node).toBeString();
    const run = Bun.spawn([node as string, "probe.mjs"], {
      cwd: dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    const [stdout, stderr, code] = await Promise.all([
      new Response(run.stdout).text(),
      new Response(run.stderr).text(),
      run.exited,
    ]);
    expect(stderr).toBe("");
    expect(code).toBe(0);

    const result = JSON.parse(stdout) as Record<string, unknown>;
    expect(Number(String(result.node).split(".")[0])).toBeGreaterThanOrEqual(
      NODE_MAJOR,
    );
    expect(result).toMatchObject({
      worker: "undefined",
      identity: "function",
      // No entry has a default export: TypeScript refuses a default import
      // of each (scripts/checkConsumerTypes.mjs), so Node must too.
      default: false,
      firstCall: "DatabaseWorkerError",
      session: "function",
    });
    expect(result.verifier).toBeGreaterThan(0);
  }, 60_000);
});
