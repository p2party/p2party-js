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
