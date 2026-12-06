// Each package says its own version: VERSION of its main entry is the
// version of its package.json.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "..");
const PACKAGES = (
  JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    workspaces: string[];
  }
).workspaces.map((workspace) => workspace.replace(/^packages\//u, ""));

describe("VERSION", () => {
  test.each(PACKAGES)("@p2party/%s exports its own version", async (name) => {
    const { version } = JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    ) as { version: string };
    const entry = (await import(`@p2party/${name}`)) as { VERSION?: unknown };
    expect(entry.VERSION).toBe(version);
  });
});

// Each package is published to npm from its release tarball: public, from
// this repository's folder of it, naming the packages it uses by the exact
// version npm holds.
describe("the published manifest", () => {
  type Manifest = {
    name: string;
    version: string;
    private?: boolean;
    publishConfig?: { access?: string };
    repository?: { type?: string; url?: string; directory?: string };
    dependencies?: Record<string, string>;
  };
  const manifest = (name: string) =>
    JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    ) as Manifest;

  test.each(PACKAGES)("@p2party/%s is public, from its folder", (name) => {
    const { private: hidden, publishConfig, repository } = manifest(name);
    expect(hidden).toBeUndefined();
    expect(publishConfig).toEqual({ access: "public" });
    expect(repository).toEqual({
      type: "git",
      url: "git+https://github.com/p2party/p2party-js.git",
      directory: `packages/${name}`,
    });
  });

  test.each(PACKAGES)(
    "@p2party/%s names each package of this repository by its exact version",
    (name) => {
      for (const [dependency, wanted] of Object.entries(
        manifest(name).dependencies ?? {},
      )) {
        const used = dependency.replace(/^@p2party\//u, "");
        if (dependency === used || !PACKAGES.includes(used)) continue;
        expect([dependency, wanted]).toEqual([
          dependency,
          manifest(used).version,
        ]);
      }
    },
  );
});
