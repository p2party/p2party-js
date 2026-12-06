// The tagged release workflow (.github/workflows/release.yml), read as data:
// the properties that keep a write token and the CDN secrets away from any
// job where dependency code ran, and that let publish refuse a tarball other
// than the one the build packed. The publish job's own check runs here, in a
// shell, against a tarball, a swapped tarball, a missing digest and a dry
// run's tarball.
import { describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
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

  /** A tarball as npm packs one: package/package.json, with `dependencies`. */
  const tarball = (dir: string, dependencies: Record<string, string>) => {
    const tree = mkdtempSync(join(tmpdir(), "p2party-publish-tree-"));
    try {
      mkdirSync(join(tree, "package"));
      writeFileSync(
        join(tree, "package", "package.json"),
        JSON.stringify({ name: "@p2party/rooms", dependencies }),
      );
      const file = join(dir, "p2party-rooms-0.1.0.tgz");
      execFileSync("tar", ["-czf", file, "-C", tree, "package"]);
      const digest = createHash("sha512")
        .update(readFileSync(file))
        .digest("hex");
      writeFileSync(`${file}.sha512`, `${digest}  p2party-rooms-0.1.0.tgz\n`);
      return digest;
    } finally {
      rmSync(tree, { recursive: true, force: true });
    }
  };
  const RELEASED = {
    "@p2party/session":
      "https://github.com/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
  };

  const runCheck = (
    tamper: (dir: string) => string | void,
    packed?: (digest: string) => string,
  ) => {
    const dir = mkdtempSync(join(tmpdir(), "p2party-publish-check-"));
    try {
      const digest = tamper(dir) ?? tarball(dir, RELEASED);
      return spawnSync("bash", ["-c", check?.run ?? "exit 99"], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          PACKAGE: "rooms",
          VERSION: "0.1.0",
          GITHUB_REF_NAME: "rooms-v0.1.0",
          PACKED_SHA512: packed ? packed(digest) : digest,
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
      runCheck(
        (dir) => tarball(dir, { ...RELEASED, extra: "1.0.0" }),
        () =>
          createHash("sha512").update("the tarball packed first").digest("hex"),
      ),
    ).not.toBe(0);
  });

  test("refuses when the build recorded no digest", () => {
    expect(
      runCheck(
        () => {},
        () => "",
      ),
    ).not.toBe(0);
  });

  test("refuses a dry run's tarball, by its name or by its manifest", () => {
    expect(
      runCheck((dir) => {
        const digest = tarball(dir, RELEASED);
        renameSync(
          join(dir, "p2party-rooms-0.1.0.tgz"),
          join(dir, "p2party-rooms-0.1.0.dry-run.tgz"),
        );
        return digest;
      }),
    ).not.toBe(0);
    expect(
      runCheck((dir) =>
        tarball(dir, {
          "@p2party/session":
            "http://127.0.0.1:5873/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
        }),
      ),
    ).not.toBe(0);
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
