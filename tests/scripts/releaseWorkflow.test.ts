// The tagged release workflow (.github/workflows/release.yml), read as data:
// the properties that keep a write token and the CDN secrets away from any
// job where dependency code ran, and that let publish refuse a tarball other
// than the one the build packed. The publish job's own check runs here, in a
// shell, against a tarball, a swapped tarball and a missing digest.
import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

type Step = {
  name?: string;
  id?: string;
  uses?: string;
  run?: string;
  env?: Record<string, string>;
  with?: Record<string, unknown>;
};
type Job = {
  needs?: string | string[];
  permissions?: Record<string, string>;
  outputs?: Record<string, string>;
  env?: Record<string, string>;
  steps: Step[];
};

const workflow = Bun.YAML.parse(
  readFileSync(
    join(import.meta.dir, "../../.github/workflows/release.yml"),
    "utf8",
  ),
) as { permissions: Record<string, string>; jobs: Record<string, Job> };
const { build, publish, cdn } = workflow.jobs;
const index = (job: Job, match: (step: Step) => boolean) => {
  const found = job.steps.findIndex(match);
  if (found < 0) throw new Error("no such step");
  return found;
};
const runs = (step: Step, text: string) => step.run?.includes(text) ?? false;

describe("the build job", () => {
  test("reads only, and runs every check before it packs", () => {
    expect(workflow.permissions).toEqual({ contents: "read" });
    expect(build.permissions).toEqual({ contents: "read" });
    const check = index(build, (step) => runs(step, "npm run check"));
    const pack = index(build, (step) => runs(step, "release:pack"));
    expect(check).toBeLessThan(pack);
  });

  test("records the tarball's SHA-512 in the step that packs it", () => {
    const pack = build.steps[index(build, (step) => step.id === "pack")];
    const lines = pack.run?.trim().split("\n") ?? [];
    const packing = lines.findIndex((line) => line.includes("release:pack"));
    expect(packing).toBeGreaterThanOrEqual(0);
    expect(lines.slice(packing + 1).join("\n")).toMatch(
      /sha512sum[^\n]*\n[^\n]*sha512=\$\{digest\}" >> "\$GITHUB_OUTPUT"/u,
    );
    expect(build.outputs?.sha512).toBe("${{ steps.pack.outputs.sha512 }}");
  });

  test("runs nothing after packing but the hand-on", () => {
    const pack = index(build, (step) => step.id === "pack");
    expect(
      build.steps.slice(pack + 1).map((step) => step.uses?.split("@")[0]),
    ).toEqual(["actions/upload-artifact"]);
  });
});

describe("the publish job", () => {
  test("alone can write, and checks out, installs and builds nothing", () => {
    expect(publish.permissions).toEqual({ contents: "write" });
    expect(cdn.permissions).toEqual({ contents: "read" });
    for (const step of publish.steps) {
      expect(step.uses?.split("@")[0] ?? "run").toMatch(
        /^(?:run|actions\/download-artifact)$/u,
      );
      expect(step.run ?? "").not.toMatch(/\b(?:npm|npx|node|bun|yarn)\b/u);
    }
    expect(publish.env?.PACKED_SHA512).toBe(
      "${{ needs.build.outputs.sha512 }}",
    );
  });

  const check = publish.steps.find(
    (step) => step.name === "Check the tarball and the tag",
  );

  const runCheck = (tamper: (dir: string) => void, packed?: string) => {
    const dir = mkdtempSync(join(tmpdir(), "p2party-publish-check-"));
    try {
      const tarball = "p2party-rooms-0.1.0.tgz";
      const bytes = Buffer.from("the tarball the build packed");
      const digest = createHash("sha512").update(bytes).digest("hex");
      writeFileSync(join(dir, tarball), bytes);
      writeFileSync(join(dir, `${tarball}.sha512`), `${digest}  ${tarball}\n`);
      tamper(dir);
      return spawnSync("bash", ["-c", check?.run ?? "exit 99"], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          PACKAGE: "rooms",
          VERSION: "0.1.0",
          GITHUB_REF_NAME: "rooms-v0.1.0",
          PACKED_SHA512: packed ?? digest,
        },
      }).status;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  test("passes the tarball the build packed", () => {
    expect(runCheck(() => {})).toBe(0);
  });

  test("refuses a tarball swapped after packing, with a .sha512 to match", () => {
    expect(
      runCheck((dir) => {
        const bytes = Buffer.from("a tarball written after the digest");
        writeFileSync(join(dir, "p2party-rooms-0.1.0.tgz"), bytes);
        writeFileSync(
          join(dir, "p2party-rooms-0.1.0.tgz.sha512"),
          `${createHash("sha512").update(bytes).digest("hex")}  p2party-rooms-0.1.0.tgz\n`,
        );
      }),
    ).not.toBe(0);
  });

  test("refuses when the build recorded no digest", () => {
    expect(runCheck(() => {}, "")).not.toBe(0);
  });
});

describe("the CDN job", () => {
  test("installs without running scripts, and gives the secrets to the upload alone", () => {
    const install = cdn.steps.filter((step) => runs(step, "npm ci"));
    expect(install.map((step) => step.run?.trim())).toEqual([
      "npm ci --ignore-scripts",
    ]);
    const secret = cdn.steps.filter((step) =>
      Object.values(step.env ?? {}).some((value) => value.includes("secrets.")),
    );
    expect(secret.map((step) => step.run?.trim())).toEqual([
      "node scripts/uploadToCDN.mjs",
    ]);
    expect(JSON.stringify(cdn.env)).not.toContain("secrets.");
    const checked = cdn.steps.find((step) => step.name === "Check the tarball");
    expect(checked?.run).toContain('= "$PACKED_SHA512"');
    expect(cdn.env?.PACKED_SHA512).toBe("${{ needs.build.outputs.sha512 }}");
  });
});
