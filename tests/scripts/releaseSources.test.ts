// A release ships committed bytes only (scripts/buildRelease.mjs,
// scripts/packageStage.mjs). Each case runs the release tooling of this
// checkout in a scratch clone, as a review did when it found that
// `release:pack` shipped an uncommitted export and an untracked, ignored
// `src/.env.local`.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import {
  appendFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";

const ROOT = join(import.meta.dir, "../..");
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, encoding: "utf8" });

let work: string;
let clone: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "p2party-release-sources-"));
  clone = join(work, "clone");
  git(ROOT, "clone", "--quiet", "--shared", ROOT, clone);
  // The clone holds this checkout as it is: its uncommitted changes and new
  // files under packages/ and scripts/, committed there.
  const diff = execFileSync("git", ["diff", "HEAD", "--binary"], {
    cwd: ROOT,
    maxBuffer: 256 * 1024 * 1024,
  });
  if (diff.length > 0)
    execFileSync("git", ["apply", "--whitespace=nowarn"], {
      cwd: clone,
      input: diff,
    });
  for (const file of git(
    ROOT,
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z",
    "--",
    "packages",
    "scripts",
    "tests",
  )
    .split("\0")
    .filter(Boolean)) {
    mkdirSync(dirname(join(clone, file)), { recursive: true });
    cpSync(join(ROOT, file), join(clone, file));
  }
  git(clone, "add", "-A");
  git(
    clone,
    "-c",
    "user.name=release test",
    "-c",
    "user.email=release-test@example.invalid",
    "commit",
    "--quiet",
    "--allow-empty",
    "--no-verify",
    "-m",
    "The tree under test",
  );
  symlinkSync(join(ROOT, "node_modules"), join(clone, "node_modules"));
});

afterAll(() => rmSync(work, { recursive: true, force: true }));

const releasePack = (name: string, args: string[] = [], origin = "") =>
  spawnSync("node", ["../../scripts/buildRelease.mjs", ...args], {
    cwd: join(clone, "packages", name),
    encoding: "utf8",
    env: { ...process.env, P2PARTY_RELEASE_ORIGIN: origin },
  });

const restore = () => {
  git(clone, "checkout", "--quiet", "--", ".");
  git(clone, "clean", "--quiet", "-fdx", "--", "packages");
};

describe("release:pack builds committed bytes only", () => {
  test("an uncommitted export stops it before the build", () => {
    appendFileSync(
      join(clone, "packages/protocol/src/index.ts"),
      "export const leaked = 1;\n",
    );
    try {
      const result = releasePack("protocol");
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("packages/protocol/src/index.ts");
      expect(result.stdout).not.toContain("[3/7]");
    } finally {
      restore();
    }
  });

  test("an untracked source file stops it", () => {
    writeFileSync(
      join(clone, "packages/protocol/src/extra.ts"),
      "export const extra = 1;\n",
    );
    try {
      const result = releasePack("protocol");
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("packages/protocol/src/extra.ts");
    } finally {
      restore();
    }
  });

  test("a change to the release tooling stops it", () => {
    appendFileSync(join(clone, "scripts/packageStage.mjs"), "\n");
    try {
      const result = releasePack("protocol");
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("scripts/packageStage.mjs");
    } finally {
      restore();
    }
  });

  test("an ignored src/.env.local is never staged", () => {
    const secret = join(clone, "packages/wallet/src/.env.local");
    writeFileSync(secret, "SECRET=1\n");
    const stage = join(work, "wallet-stage");
    try {
      // .gitignore hides it, so `git status` reports nothing: only staging
      // from git's index keeps it out.
      expect(git(clone, "status", "--porcelain", "--", "packages/wallet")).toBe(
        "",
      );
      const staged = execFileSync(
        "node",
        [
          "--input-type=module",
          "-e",
          `const { stagePackage } = await import(${JSON.stringify(join(clone, "scripts/packageStage.mjs"))});
stagePackage({ name: "@p2party/wallet", stageRoot: ${JSON.stringify(stage)} });`,
        ],
        { cwd: clone, encoding: "utf8" },
      );
      expect(staged).toBe("");
      const files = readdirSync(stage, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile())
        .map((entry) =>
          relative(stage, join(entry.parentPath, entry.name))
            .split("\\")
            .join("/"),
        )
        .sort();
      expect(files).not.toContain("src/.env.local");
      const tracked = git(clone, "ls-files", "--", "packages/wallet")
        .split("\n")
        .filter(Boolean)
        .map((file) => file.slice("packages/wallet/".length));
      expect(files).toEqual(
        [...new Set(["LICENSE.md", ...tracked])]
          .filter((file) => file !== "tests" && !file.startsWith("tests/"))
          .sort(),
      );
    } finally {
      rmSync(stage, { recursive: true, force: true });
      restore();
    }
  });
});

describe("a dry run cannot pass for a release", () => {
  const mirror = "http://127.0.0.1:5873";

  test("another release origin needs --dry-run", () => {
    const result = releasePack("protocol", [], mirror);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(
      `P2PARTY_RELEASE_ORIGIN=${mirror} is for a dry run only`,
    );
    expect(readdirSync(clone).filter((file) => file.endsWith(".tgz"))).toEqual(
      [],
    );
  });

  test("a dry run's tarball is named as one, and the CDN scripts refuse it", () => {
    try {
      const result = releasePack("protocol", ["--dry-run"], mirror);
      expect(result.status).toBe(0);
      expect(result.stdout).toContain("DRY RUN against");
      expect(
        readdirSync(clone)
          .filter((file) => file.includes(".tgz"))
          .sort(),
      ).toEqual([
        "p2party-protocol-0.1.0.dry-run.tgz",
        "p2party-protocol-0.1.0.dry-run.tgz.sha512",
      ]);
      const read = (args: string[]) =>
        spawnSync(
          "node",
          [
            "--input-type=module",
            "-e",
            `const { readReleaseTarball } = await import(${JSON.stringify(join(clone, "scripts/releaseTarball.mjs"))});
readReleaseTarball();`,
            "--",
            ...args,
          ],
          {
            cwd: clone,
            encoding: "utf8",
            env: {
              ...process.env,
              P2PARTY_RELEASE_TARBALL: join(
                clone,
                "p2party-protocol-0.1.0.dry-run.tgz",
              ),
            },
          },
        );
      const refused = read([]);
      expect(refused.status).not.toBe(0);
      expect(refused.stderr).toContain("was packed for a dry run");
      expect(read(["--dry-run"]).status).toBe(0);
    } finally {
      for (const file of readdirSync(clone))
        if (file.includes(".tgz")) rmSync(join(clone, file));
    }
  });
});
