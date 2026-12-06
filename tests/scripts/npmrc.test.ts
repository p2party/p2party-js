// No @p2party package comes from a registry (.npmrc, docs/releasing.md).
// When a workspace names another at a version that workspace is not, npm
// looks the name up in a registry; the repository's .npmrc points the scope
// at an address that never resolves, so the install fails instead of
// fetching whatever is published as @p2party/<name> on the public registry.
// As a review checked it: bump one version, `npm install --offline`.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const releaseNames: string = "../../scripts/releaseNames.mjs";
const { APPLICATION_NPMRC } = (await import(releaseNames)) as {
  APPLICATION_NPMRC: string;
};

const ROOT = join(import.meta.dir, "../..");
const NOWHERE = "https://p2party-has-no-registry.invalid/";
let work: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "p2party-npmrc-"));
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

/** Three workspaces as this repository declares them, with protocol moved
 * to a version session does not name. */
const install = (npmrc: string) => {
  const tree = mkdtempSync(join(work, "tree-"));
  const names = ["crypto", "protocol", "session"];
  writeFileSync(
    join(tree, "package.json"),
    JSON.stringify({
      name: "workspaces",
      private: true,
      workspaces: names.map((name) => `packages/${name}`),
    }),
  );
  for (const name of names) {
    const manifest = JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    );
    delete manifest.scripts;
    delete manifest.devDependencies;
    if (name === "protocol") manifest.version = "0.0.0-moved";
    mkdirSync(join(tree, "packages", name), { recursive: true });
    writeFileSync(
      join(tree, "packages", name, "package.json"),
      JSON.stringify(manifest),
    );
  }
  writeFileSync(join(tree, ".npmrc"), npmrc);
  const result = spawnSync(
    "npm",
    ["install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund"],
    {
      cwd: tree,
      encoding: "utf8",
      env: { ...process.env, npm_config_cache: join(tree, "cache") },
    },
  );
  return { status: result.status, output: result.stdout + result.stderr };
};

describe("@p2party never comes from a registry", () => {
  test("the repository's .npmrc fails the install at an address that never resolves", () => {
    const copy = join(work, "npmrc");
    copyFileSync(join(ROOT, ".npmrc"), copy);
    const { status, output } = install(readFileSync(copy, "utf8"));
    expect(status).not.toBe(0);
    expect(output).toContain(`${NOWHERE}@p2party%2fprotocol`);
    expect(output).not.toContain("registry.npmjs.org");
  });

  test("an application's .npmrc, as the release check writes it, says the same", () => {
    expect(APPLICATION_NPMRC).toContain(`@p2party:registry=${NOWHERE}\n`);
    expect(APPLICATION_NPMRC).toContain("allow-remote=root\n");
  });

  test("without the line, npm looks the name up in a registry", () => {
    const { status, output } = install("allow-remote=root\n");
    expect(status).not.toBe(0);
    expect(output).toContain("@p2party%2fprotocol");
    expect(output).not.toContain(NOWHERE);
  });
});
