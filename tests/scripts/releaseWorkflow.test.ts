// The tagged release workflow (.github/workflows/release.yml), read as data:
// the properties that keep a write token, the npm identity and the CDN
// secrets away from any job where dependency code ran, and that let publish
// and npm refuse a tarball other than the one the build packed. The jobs' own
// scripts run here, in a shell, with stand-ins for gh and npm: the checks
// against a swapped tarball, a missing digest and a dry run's tarball; the
// GitHub release made once and never repaired; npm found holding the same
// bytes, refused when it holds others, or asked to stage the version.
import { describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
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
  environment?: string;
  permissions?: Record<string, string>;
  outputs?: Record<string, string>;
  env?: Record<string, string>;
  steps: Step[];
};

type Workflow = {
  permissions: Record<string, string>;
  jobs: Record<string, Job>;
};
const readWorkflow = (file: string) =>
  Bun.YAML.parse(
    readFileSync(
      join(import.meta.dir, "../../.github/workflows", file),
      "utf8",
    ),
  ) as Workflow;
const workflow = readWorkflow("release.yml");
const ci = readWorkflow("ci.yml");
const { build, publish, npm, cdn } = workflow.jobs as Record<string, Job> & {
  build: Job;
  publish: Job;
  npm: Job;
  cdn: Job;
};
const index = (job: Job, match: (step: Step) => boolean) => {
  const found = job.steps.findIndex(match);
  if (found < 0) throw new Error("no such step");
  return found;
};
const runs = (step: Step, text: string) => step.run?.includes(text) ?? false;
const named = (job: Job, name: string) => {
  const step = job.steps.find((candidate) => candidate.name === name);
  if (!step?.run) throw new Error(`no step ${name}`);
  return step.run;
};

/** Executable stand-ins for commands, in a folder to put first on PATH. */
const stubs = (dir: string, commands: Record<string, string>) => {
  const bin = join(dir, "bin");
  mkdirSync(bin);
  for (const [command, script] of Object.entries(commands)) {
    writeFileSync(join(bin, command), `#!/usr/bin/env bash\n${script}\n`);
    chmodSync(join(bin, command), 0o755);
  }
  return bin;
};

describe("the build job", () => {
  const onMaster = named(build, "Verify the tag names a commit on master");
  /** The step in a repository with master, and a tag on `tagged` ("master"
   * or "branch", a commit beside master) checked out. */
  const runOnMaster = (tagged: "master" | "branch") => {
    const dir = mkdtempSync(join(tmpdir(), "p2party-tag-on-master-"));
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
    // Commits and annotated tags need an author. A CI runner has none
    // configured, so every write names one.
    const as = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
    try {
      git("init", "--quiet", "--initial-branch=master");
      const commit = (message: string) =>
        git(...as, "commit", "--quiet", "--allow-empty", "-m", message);
      commit("first");
      commit("on master");
      git("update-ref", "refs/remotes/origin/master", "master");
      git("checkout", "--quiet", "-b", "branch", "HEAD~1");
      commit("beside master");
      git("checkout", "--quiet", "--detach", tagged);
      git(...as, "tag", "-a", "-m", "release", "rooms-v0.1.0");
      return spawnSync("bash", ["-c", onMaster], {
        cwd: dir,
        encoding: "utf8",
        env: { ...process.env, GITHUB_REF_NAME: "rooms-v0.1.0" },
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  test("refuses a tag whose commit is not on master, before it installs anything", () => {
    expect(runOnMaster("master").status).toBe(0);
    const beside = runOnMaster("branch");
    expect(beside.status).not.toBe(0);
    expect(beside.stdout).toContain("which is not on master");
    const verify = index(build, (step) => step.run === onMaster);
    expect(verify).toBeLessThan(
      index(build, (step) => runs(step, "npm install --global")),
    );
    expect(verify).toBeLessThan(index(build, (step) => runs(step, "npm ci")));
  });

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
  const tarball = (
    dir: string,
    dependencies: Record<string, string>,
    field = "dependencies",
  ) => {
    const tree = mkdtempSync(join(tmpdir(), "p2party-publish-tree-"));
    try {
      mkdirSync(join(tree, "package"));
      writeFileSync(
        join(tree, "package", "package.json"),
        JSON.stringify({ name: "@p2party/rooms", [field]: dependencies }),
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
    "@p2party/session": "0.1.0",
    "@p2party/ledger-client": "0.7.2-testnet.2",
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

  test("is the npm job's check, word for word", () => {
    expect(named(npm, "Check the tarball and the tag")).toBe(check?.run ?? "");
  });

  test("refuses a dry run's tarball, and one naming a dependency inexactly", () => {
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
    for (const wanted of [
      "http://127.0.0.1:5873/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
      "https://github.com/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
      "^0.1.0",
      "0.1",
      "latest",
    ])
      expect(
        runCheck((dir) => tarball(dir, { "@p2party/session": wanted })),
      ).not.toBe(0);
  });

  test("is the release scripts' check: peer and optional dependencies too", async () => {
    const { inexactDependencies } = (await import(
      // @ts-expect-error: a script of the repository, not a typed module
      "../../scripts/releaseNames.mjs"
    )) as { inexactDependencies: (manifest: object) => string[] };
    expect(
      inexactDependencies({
        dependencies: { a: "1.2.3" },
        peerDependencies: { b: "^1.0.0", c: "0.7.2-testnet.2" },
        optionalDependencies: { d: "latest" },
      }),
    ).toEqual(["b ^1.0.0", "d latest"]);
  });

  test("transfer consumers install the shared SDK without a second copy of the bundled libraries", async () => {
    const { releaseManifest } = await import(
      // @ts-expect-error: repository build script
      "../../scripts/packageStage.mjs"
    );
    const manifest = JSON.parse(
      readFileSync(
        join(import.meta.dir, "../../packages/transfers/package.json"),
        "utf8",
      ),
    );
    const released = releaseManifest(manifest);
    expect(Object.keys(released.dependencies).sort()).toEqual([
      "@p2party/crypto",
      "@p2party/net",
      "@p2party/protocol",
      "@p2party/rooms",
    ]);
    expect(manifest.dependencies["@cloudflare/privacypass-ts"]).toBeDefined();
    for (const name of ["@p2party/rooms", "missing-dependency"]) {
      expect(() =>
        releaseManifest({ ...manifest, p2party: { bundledLibraries: [name] } }),
      ).toThrow();
    }
  });

  test("holds peer and optional dependencies to exact versions too", () => {
    for (const field of ["peerDependencies", "optionalDependencies"]) {
      expect(runCheck((dir) => tarball(dir, RELEASED, field))).toBe(0);
      for (const wanted of ["^0.1.0", "latest", "file:../session"])
        expect(
          runCheck((dir) =>
            tarball(dir, { "@p2party/session": wanted }, field),
          ),
        ).not.toBe(0);
    }
  });
});

describe("the GitHub release", () => {
  const create = named(publish, "Create the GitHub release");
  const TARBALL = "p2party-rooms-0.1.0.tgz";

  /** The step, with a gh that holds `existing` (a folder of assets) or no
   * release, or cannot be read. What gh was asked to create is returned. */
  const runCreate = (existing?: Record<string, string> | "unreadable") => {
    const dir = mkdtempSync(join(tmpdir(), "p2party-release-create-"));
    try {
      writeFileSync(join(dir, TARBALL), "the tarball");
      writeFileSync(join(dir, `${TARBALL}.sha512`), "the digest");
      const held = join(dir, "held");
      if (existing && existing !== "unreadable") {
        mkdirSync(held);
        for (const [file, text] of Object.entries(existing))
          writeFileSync(join(held, file), text);
      }
      const log = join(dir, "gh.log");
      const bin = stubs(dir, {
        gh: `case "$1 $2" in
  "release view")
    if [ "$STUB_UNREADABLE" = yes ]; then echo "HTTP 502: Bad Gateway" >&2; exit 1; fi
    if [ -d "$STUB_HELD" ]; then echo '{"tagName":"rooms-v0.1.0"}'; exit 0; fi
    echo "release not found" >&2; exit 1 ;;
  "release download") cp "$STUB_HELD"/* "$5"/ ;;
  "release create") echo "$@" >> "$STUB_LOG" ;;
  *) exit 99 ;;
esac`,
      });
      const result = spawnSync("bash", ["-c", create], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          PACKAGE: "rooms",
          VERSION: "0.1.0",
          GITHUB_REF_NAME: "rooms-v0.1.0",
          STUB_HELD: held,
          STUB_LOG: log,
          STUB_UNREADABLE: existing === "unreadable" ? "yes" : "no",
        },
      });
      return {
        status: result.status,
        output: result.stdout + result.stderr,
        created: existsSync(log) ? readFileSync(log, "utf8") : "",
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  test("is created, from the tag, when there is none", () => {
    const { status, created } = runCreate();
    expect(status).toBe(0);
    expect(created).toContain("release create rooms-v0.1.0 --verify-tag");
    expect(created).toContain(`${TARBALL} ${TARBALL}.sha512`);
  });

  test("that already holds exactly these two files passes untouched", () => {
    const { status, output, created } = runCreate({
      [TARBALL]: "the tarball",
      [`${TARBALL}.sha512`]: "the digest",
    });
    expect(status).toBe(0);
    expect(output).toContain("already holds these two files");
    expect(created).toBe("");
  });

  test("that holds other files fails, and is never repaired", () => {
    for (const held of <Record<string, string>[]>[
      { [TARBALL]: "another tarball", [`${TARBALL}.sha512`]: "the digest" },
      { [TARBALL]: "the tarball" },
      {
        [TARBALL]: "the tarball",
        [`${TARBALL}.sha512`]: "the digest",
        "notes.txt": "",
      },
    ]) {
      const { status, output, created } = runCreate(held);
      expect(status).not.toBe(0);
      expect(output).toContain("exists with other files");
      expect(created).toBe("");
    }
  });

  test("that cannot be read is neither assumed missing nor created", () => {
    const { status, created } = runCreate("unreadable");
    expect(status).not.toBe(0);
    expect(created).toBe("");
  });
});

describe("the npm job", () => {
  test("has the npm identity alone, and checks out, installs and builds nothing", () => {
    expect(npm.needs).toBe("build");
    expect(npm.environment).toBe("npm");
    expect(npm.permissions).toEqual({ contents: "read", "id-token": "write" });
    for (const job of [build, publish, cdn])
      expect(job.permissions?.["id-token"]).toBeUndefined();
    expect(npm.steps.map((step) => step.uses?.split("@")[0] ?? "run")).toEqual([
      "actions/download-artifact",
      "run",
      "actions/setup-node",
      "run",
      "run",
    ]);
    const setup = npm.steps.find((step) =>
      step.uses?.startsWith("actions/setup-node"),
    );
    expect(setup?.with?.["registry-url"]).toBe("https://registry.npmjs.org");
    // Nothing but the pinned npm tarball (see "installing npm").
    for (const step of npm.steps)
      expect(step.run ?? "").not.toMatch(
        /npm (?:ci|install)(?! --global --ignore-scripts --offline "\$tarball"\n)/u,
      );
    expect(named(npm, "Install pinned npm")).toBe(
      named(build, "Install pinned npm"),
    );
    expect(named(npm, "Check the tarball and the tag")).toContain(
      '= "$PACKED_SHA512"',
    );
    expect(npm.env?.PACKED_SHA512).toBe("${{ needs.build.outputs.sha512 }}");
  });

  const stage = named(npm, "Stage on npm, or find npm holding these bytes");
  const DIGEST = createHash("sha512").update("the tarball").digest("hex");
  const INTEGRITY = `sha512-${Buffer.from(DIGEST, "hex").toString("base64")}`;
  const E404 = '{"error":{"code":"E404","summary":"Not Found"}}';

  /** The step against an npm that holds `held` for the version (an
   * integrity, or "missing" / "no package" / "unreadable"); `staging` is how
   * npm stage publish exits; `named` is how npm answers whether the package
   * exists, when it has the package ("unreadable": no answer). */
  const runStage = (
    held: string,
    { version = "0.1.0", staging = 0, named = "readable" } = {},
  ) => {
    const dir = mkdtempSync(join(tmpdir(), "p2party-npm-stage-"));
    try {
      const tarball = `p2party-rooms-${version}.tgz`;
      writeFileSync(join(dir, tarball), "the tarball");
      const log = join(dir, "npm.log");
      const bin = stubs(dir, {
        npm: `if [ "$1" = view ] && [ "$3" = dist.integrity ]; then
  case "$STUB_HELD" in
    missing|"no package") echo '${E404}'; exit 1 ;;
    unreadable) echo '{"error":{"code":"ETIMEDOUT"}}'; exit 1 ;;
    *) printf '["%s"]\\n' "$STUB_HELD"; exit 0 ;;
  esac
fi
if [ "$1" = view ]; then
  if [ "$STUB_HELD" = "no package" ]; then echo '${E404}'; exit 1; fi
  if [ "$STUB_NAMED" = unreadable ]; then echo '{"error":{"code":"ETIMEDOUT"}}'; exit 1; fi
  echo '"@p2party/rooms"'; exit 0
fi
if [ "$1 $2" = "stage publish" ]; then
  echo "$@" >> "$STUB_LOG"
  if [ "$STUB_STAGING" = 409 ]; then echo "npm error code E409" >&2; exit 1; fi
  exit "$STUB_STAGING"
fi
exit 99`,
      });
      const result = spawnSync("bash", ["-c", stage], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          PACKAGE: "rooms",
          VERSION: version,
          PACKED_SHA512: DIGEST,
          STUB_HELD: held,
          STUB_LOG: log,
          STUB_STAGING: String(staging),
          STUB_NAMED: named,
        },
      });
      return {
        status: result.status,
        output: result.stdout + result.stderr,
        staged: existsSync(log) ? readFileSync(log, "utf8").trim() : "",
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  test("passes when npm holds the GitHub release's bytes", () => {
    const { status, output, staged } = runStage(INTEGRITY);
    expect(status).toBe(0);
    expect(output).toContain(`npm holds @p2party/rooms@0.1.0 as ${INTEGRITY}`);
    expect(staged).toBe("");
  });

  test("fails loudly when npm holds other bytes, and stages nothing", () => {
    const { status, output, staged } = runStage(
      `sha512-${Buffer.from(createHash("sha512").update("other").digest()).toString("base64")}`,
    );
    expect(status).not.toBe(0);
    expect(output).toContain(`not this release's ${INTEGRITY}`);
    expect(staged).toBe("");
  });

  test("stages a version npm lacks, under latest", () => {
    expect(runStage("missing").staged).toBe(
      "stage publish ./p2party-rooms-0.1.0.tgz --tag latest --access public",
    );
  });

  test("names no dist-tag but latest: a release is x.y.z", () => {
    // verifyReleaseTag.mjs refuses a prerelease before anything is built,
    // so the job has no other dist-tag to name.
    expect(
      [...stage.matchAll(/--tag\s+(\S+)/gu)].map(([, tag]) => tag),
    ).toEqual(["latest"]);
  });

  test("a first version that cannot be staged fails, saying why and what next", () => {
    const { status, output } = runStage("no package", { staging: 1 });
    expect(status).not.toBe(0);
    expect(output).toContain("@p2party/rooms is not on npm yet");
    expect(output).toContain("expected and harmless");
    expect(output).toContain("run this job again");
  });

  test("a version npm will not stage again (E409) fails, naming both causes", () => {
    // npm is still processing a new package's first publish, or the version
    // is staged already: npm view lists a staged version only once the owner
    // approves it, so a re-run before then tries to stage it again.
    const { status, output } = runStage("missing", { staging: 409 });
    expect(status).not.toBe(0);
    expect(output).toContain(
      "still be processing this package's first publish",
    );
    expect(output).toContain("run this job again in a few minutes");
    expect(output).toContain(
      "already staged and waits for approval on npmjs.com",
    );
    expect(output).not.toContain("is not on npm yet");
  });

  test("a package npm cannot be asked about is not taken for a first version", () => {
    const { status, output, staged } = runStage("missing", {
      named: "unreadable",
      staging: 1,
    });
    expect(status).not.toBe(0);
    expect(output).toContain(
      "npm could not be asked whether @p2party/rooms exists",
    );
    expect(output).not.toContain("is not on npm yet");
    expect(staged).toBe("");
  });

  test("an npm that cannot be read is not taken for a missing version", () => {
    const { status, staged } = runStage("unreadable");
    expect(status).not.toBe(0);
    expect(staged).toBe("");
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

  test("restores no cache into the job with the secrets", () => {
    const setup = cdn.steps.filter((step) =>
      step.uses?.startsWith("actions/setup-node@"),
    );
    expect(setup.map((step) => step.with?.["package-manager-cache"])).toEqual([
      false,
    ]);
    expect(setup[0]?.with?.cache).toBeUndefined();
  });

  test("reads its secrets from the cdn environment, and does not wait for npm", () => {
    expect(cdn.environment).toBe("cdn");
    expect(cdn.needs).toEqual(["build", "publish"]);
    const upload = cdn.steps.find(
      (step) => step.run?.trim() === "node scripts/uploadToCDN.mjs",
    );
    expect(Object.keys(upload?.env ?? {}).sort()).toEqual([
      "AWS_S3_ACCESS_KEY",
      "AWS_S3_BUCKET",
      "AWS_S3_REGION",
      "AWS_S3_SECRET_KEY",
    ]);
  });
});

// npm itself comes from the registry's tarball of npm 12.2.3, checked
// against the SHA-512 the registry gives for it (written into the step)
// before anything of it runs, and installed offline without its scripts.
describe("installing npm", () => {
  const INTEGRITY =
    "sha512-ovmNRRe76Jvcp1E6iOePQ6H9Zr4XMOrqgfaeGNhtRvP3XSl2Lo/a9C1N5/jRlLLrsqCem/omgGdZHpZ5a6yn1Q==";
  const jobs = [...Object.entries(workflow.jobs), ...Object.entries(ci.jobs)];
  const installs = jobs.flatMap(([name, job]) =>
    job.steps
      .filter((step) =>
        /\bnpm (?:install|i)\b[^\n]*--global/u.test(step.run ?? ""),
      )
      .map((step) => ({ name, step })),
  );

  test("every job that installs npm installs the pinned tarball, checked first", () => {
    expect(installs.map(({ name }) => name).sort()).toEqual([
      "build",
      "cdn",
      "npm",
      "verify",
    ]);
    for (const { step } of installs) {
      expect(step.name).toBe("Install pinned npm");
      expect(step.env).toEqual({
        NPM_TARBALL: "https://registry.npmjs.org/npm/-/npm-12.2.3.tgz",
        NPM_INTEGRITY: INTEGRITY,
      });
      expect(step.run).toBe(installs[0]!.step.run);
      expect(step.run).not.toContain("npm@");
      const lines = step.run!.trim().split("\n");
      const check = lines.findIndex((line) =>
        line.includes('!= "$NPM_INTEGRITY"'),
      );
      const install = lines.findIndex((line) => line.includes("npm install"));
      expect(check).toBeGreaterThan(0);
      expect(check).toBeLessThan(install);
      expect(lines[install]!.trim()).toBe(
        'npm install --global --ignore-scripts --offline "$tarball"',
      );
    }
  });

  /** The step with curl and npm stood in for: curl writes `bytes`. */
  const runInstall = (bytes: string, integrity = INTEGRITY) => {
    const dir = mkdtempSync(join(tmpdir(), "p2party-npm-install-"));
    try {
      const log = join(dir, "npm.log");
      const bin = stubs(dir, {
        curl: `while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then printf '%s' "$STUB_BYTES" > "$2"; fi
  shift
done`,
        npm: `if [ "$1" = --version ]; then echo 12.2.3; exit 0; fi
echo "$@" >> "$STUB_LOG"`,
      });
      const result = spawnSync("bash", ["-c", installs[0]!.step.run!], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          RUNNER_TEMP: dir,
          NPM_TARBALL: installs[0]!.step.env!.NPM_TARBALL!,
          NPM_INTEGRITY: integrity,
          STUB_BYTES: bytes,
          STUB_LOG: log,
        },
      });
      return {
        status: result.status,
        output: result.stdout + result.stderr,
        installed: existsSync(log) ? readFileSync(log, "utf8").trim() : "",
        dir,
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  test("refuses a tarball with other bytes, and installs nothing", () => {
    const { status, output, installed } = runInstall("other bytes");
    expect(status).not.toBe(0);
    expect(output).toContain(
      `not the pinned ${INTEGRITY}; nothing was installed`,
    );
    expect(installed).toBe("");
  });

  test("installs the tarball whose SHA-512 is pinned, without its scripts", () => {
    const bytes = "the pinned tarball";
    const integrity = `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
    const { status, installed, dir } = runInstall(bytes, integrity);
    expect(status).toBe(0);
    expect(installed).toBe(
      `install --global --ignore-scripts --offline ${dir}/npm-12.2.3.tgz`,
    );
  });
});

describe("every workflow", () => {
  const ALLOWED = [
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1",
    "oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6",
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "mymindstorm/setup-emsdk@4528d102f7230f0e7b276855c01ea1159be0e984",
  ];
  const steps = [workflow, ci].flatMap(({ jobs }) =>
    Object.values(jobs).flatMap((job) => job.steps),
  );

  test("uses only the allowed actions, each at its pinned commit", () => {
    for (const { uses } of steps) if (uses) expect(ALLOWED).toContain(uses);
  });

  test("reads only by default", () => {
    expect(workflow.permissions).toEqual({ contents: "read" });
    expect(ci.permissions).toEqual({ contents: "read" });
  });

  test("never makes a tag", () => {
    for (const { run } of steps) {
      expect(run ?? "").not.toMatch(/\bgit (?:tag|push)\b/u);
      if (run?.includes("gh release create"))
        expect(run).toContain("--verify-tag");
    }
  });

  test("checks that the WASM build reproduces the committed crypto files and README", () => {
    for (const job of [build, ci.jobs.verify!])
      expect(
        job.steps.find(
          (step) =>
            step.name === "Verify generated crypto sources are reproducible",
        )?.run,
      ).toBe(
        "git diff --exit-code -- packages/crypto/src/libcrypto.js packages/crypto/src/libcrypto.d.ts packages/crypto/src/libcrypto.provenance.json packages/crypto/src/wasmLoader.ts packages/crypto/README.md",
      );
  });

  test("compiles the WASM before a check or a release reads it", () => {
    // release:pack compiles the crypto WASM in its own tree, from the
    // commit archived: the checkout's checks need their own.
    for (const job of [build, ci.jobs.verify!]) {
      const compile = index(job, (step) => runs(step, "npm run dist:wasm"));
      expect(compile).toBeLessThan(
        index(job, (step) => runs(step, "npm run check")),
      );
      expect(compile).toBeLessThan(
        index(job, (step) => runs(step, "release:pack")),
      );
    }
  });

  test("sets up one Node, the version every job that packs checks", () => {
    const versions = new Set(
      steps
        .filter(({ uses }) => uses?.startsWith("actions/setup-node@"))
        .map((step) => step.with?.["node-version"]),
    );
    expect([...versions]).toEqual(["26.14.0"]);
    for (const job of [build, ci.jobs.verify!])
      expect(
        job.steps.some((step) =>
          runs(step, 'test "$(node --version)" = "v26.14.0"'),
        ),
      ).toBe(true);
  });
});
