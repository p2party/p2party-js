// A release ships committed bytes only (scripts/buildRelease.mjs,
// scripts/packageStage.mjs). Each case runs the release tooling of this
// checkout in a scratch clone, as a review did when it found that
// `release:pack` shipped an uncommitted export and an untracked, ignored
// `src/.env.local`.
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  setDefaultTimeout,
  test,
} from "bun:test";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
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

const workspaceVersion = (name: string): string =>
  JSON.parse(readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"))
    .version;
const cryptoVersion = workspaceVersion("crypto");
const protocolVersion = workspaceVersion("protocol");
const protocolTarball = `p2party-protocol-${protocolVersion}.dry-run.tgz`;

let work: string;
let clone: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "p2party-release-sources-"));
  clone = join(work, "clone");
  git(ROOT, "clone", "--quiet", "--shared", "--no-tags", ROOT, clone);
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

// A case that runs a dry run of @p2party/protocol to its end takes about
// 4 s here, its declarations type-checked under every resolution.
setDefaultTimeout(30_000);

const releasePack = (
  name: string,
  args: string[] = [],
  registry = "",
  env: Record<string, string> = {},
) =>
  new Promise<{ status: number | null; stdout: string; stderr: string }>(
    (resolve) => {
      // Asynchronous, so a mirror served by this process can answer it.
      const child = spawn("node", ["../../scripts/buildRelease.mjs", ...args], {
        cwd: join(clone, "packages", name),
        env: { ...process.env, P2PARTY_DRY_RUN_REGISTRY: registry, ...env },
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => (stderr += chunk));
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    },
  );

const restore = () => {
  git(clone, "checkout", "--quiet", "--", ".");
  git(clone, "clean", "--quiet", "-fdx", "--", "packages");
};

describe("release:pack builds committed bytes only", () => {
  test("an uncommitted export stops it before the build", async () => {
    appendFileSync(
      join(clone, "packages/protocol/src/index.ts"),
      "export const leaked = 1;\n",
    );
    try {
      const result = await releasePack("protocol");
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("packages/protocol/src/index.ts");
      expect(result.stdout).not.toContain("[3/7]");
    } finally {
      restore();
    }
  });

  test("an untracked source file stops it", async () => {
    writeFileSync(
      join(clone, "packages/protocol/src/extra.ts"),
      "export const extra = 1;\n",
    );
    try {
      const result = await releasePack("protocol");
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("packages/protocol/src/extra.ts");
    } finally {
      restore();
    }
  });

  test("a change to the release tooling stops it", async () => {
    appendFileSync(join(clone, "scripts/packageStage.mjs"), "\n");
    try {
      const result = await releasePack("protocol");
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
      // What package.json lists (src/ and the documents), and the
      // declarations emitted from each module's JSDoc (types/): never the
      // tests, nor tsconfig.types.json, which emits them.
      const listed = tracked.filter(
        (file) =>
          file.startsWith("src/") ||
          ["package.json", "README.md", "API.md", "CHANGELOG.md"].includes(
            file,
          ),
      );
      const declarations = listed
        .filter((file) => /^src\/.*\.mjs$/u.test(file))
        .map((file) =>
          file.replace(/^src\//u, "types/").replace(/\.mjs$/u, ".d.mts"),
        );
      expect(files).toEqual(["LICENSE.md", ...listed, ...declarations].sort());
    } finally {
      rmSync(stage, { recursive: true, force: true });
      restore();
    }
  });
});

// The review's two ways past the committed-bytes check: a file git is told
// not to look at, and an edit made while release:pack runs, between its
// check and the staging of the file (tmp/review-2/pack/scripts/toctou.mjs).
// Both shipped the working tree's bytes; it builds from the commit now.
describe("release:pack builds from the commit, not the working tree", () => {
  /** A file of the dry run's tarball. */
  const packed = (file: string) =>
    execFileSync(
      "tar",
      ["-xzOf", join(clone, protocolTarball), `package/${file}`],
      { encoding: "utf8" },
    );
  const committed = (file: string) =>
    git(clone, "show", `HEAD:packages/protocol/${file}`);
  const clean = () => {
    for (const file of readdirSync(clone))
      if (file.includes(".tgz")) rmSync(join(clone, file));
    restore();
  };

  test("a file marked skip-worktree ships as the commit holds it", async () => {
    const files = [
      "packages/protocol/README.md",
      "packages/protocol/src/index.ts",
    ];
    appendFileSync(join(clone, files[0]!), "\nNOT IN THE COMMIT\n");
    appendFileSync(
      join(clone, files[1]!),
      "export const notInTheCommit = 1;\n",
    );
    git(clone, "update-index", "--skip-worktree", ...files);
    try {
      // git reports nothing, so the committed-bytes check cannot see them.
      expect(git(clone, "status", "--porcelain", "--", "packages")).toBe("");
      const result = await releasePack("protocol", ["--dry-run"]);
      if (result.status !== 0) throw new Error(result.stderr);
      expect(packed("README.md")).toBe(committed("README.md"));
      expect(packed("lib/protocol.mjs")).not.toContain("notInTheCommit");
    } finally {
      git(clone, "update-index", "--no-skip-worktree", ...files);
      clean();
    }
  });

  test("a package.json marked skip-worktree stops it", async () => {
    const file = "packages/protocol/package.json";
    writeFileSync(
      join(clone, file),
      readFileSync(join(clone, file), "utf8").replace(
        `"version": "${protocolVersion}"`,
        '"version": "999.0.0"',
      ),
    );
    git(clone, "update-index", "--skip-worktree", file);
    try {
      const result = await releasePack("protocol", ["--dry-run"]);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(
        `git is told not to look at these files of the release tooling, which runs from the checkout, so an edit to one would go unseen: ${file}.`,
      );
      expect(result.stdout).not.toContain("Building from commit");
    } finally {
      git(clone, "update-index", "--no-skip-worktree", file);
      clean();
    }
  });

  // The tooling runs from the checkout, not from the archive: a mark that
  // hides an edit to it stops the release before it builds anything.
  test("a release tooling file marked skip-worktree or assume-unchanged stops it", async () => {
    const skipped = "scripts/packageStage.mjs";
    const assumed = "packages/crypto/scripts/cryptoSourcePins.cjs";
    appendFileSync(join(clone, skipped), "\n// NOT IN THE COMMIT\n");
    git(clone, "update-index", "--skip-worktree", skipped);
    git(clone, "update-index", "--assume-unchanged", assumed);
    try {
      expect(git(clone, "status", "--porcelain", "--", "scripts")).toBe("");
      const result = await releasePack("protocol", ["--dry-run"]);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(
        `so an edit to one would go unseen: ${assumed}, ${skipped}.`,
      );
      expect(result.stdout).not.toContain("Building from commit");
    } finally {
      git(clone, "update-index", "--no-skip-worktree", skipped);
      git(clone, "update-index", "--no-assume-unchanged", assumed);
      clean();
    }
  });

  test("an edit made while it runs does not reach the tarball", async () => {
    const temporary = join(work, "edited-while-running");
    mkdirSync(temporary);
    const readme = join(clone, "packages/protocol/README.md");
    const original = readFileSync(readme, "utf8");
    // Its own temporary folder, where this test finds the run's.
    const running = releasePack("protocol", ["--dry-run"], "", {
      TMPDIR: temporary,
    });
    let finished = false;
    void running.then(() => (finished = true));
    const until = async (found: () => string | undefined) => {
      while (!finished) {
        const hit = found();
        if (hit) return hit;
        await Bun.sleep(2);
      }
      return undefined;
    };
    try {
      // As the review did: edit the README once the build's lib/ exists,
      // after the check, and restore it once the README is staged.
      const releaseRoot = await until(() => {
        const [folder] = readdirSync(temporary).filter((entry) =>
          entry.startsWith("p2party-release-protocol-"),
        );
        return folder && existsSync(join(temporary, folder, "lib"))
          ? join(temporary, folder)
          : undefined;
      });
      expect(releaseRoot).toBeDefined();
      writeFileSync(readme, `${original}\nEDITED WHILE IT RAN\n`);
      expect(
        await until(() =>
          existsSync(join(releaseRoot!, "package", "README.md"))
            ? "staged"
            : undefined,
        ),
      ).toBe("staged");
      await Bun.sleep(20);
      writeFileSync(readme, original);
      const result = await running;
      if (result.status !== 0) throw new Error(result.stderr);
      expect(packed("README.md")).toBe(original);
    } finally {
      writeFileSync(readme, original);
      await running;
      clean();
    }
  });
});

describe("a dry run cannot pass for a release", () => {
  const registry = "http://127.0.0.1:55871/";

  test("a dry-run registry needs --dry-run", async () => {
    const result = await releasePack("protocol", [], registry);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(
      `P2PARTY_DRY_RUN_REGISTRY=${registry} is for a dry run only`,
    );
    expect(readdirSync(clone).filter((file) => file.endsWith(".tgz"))).toEqual(
      [],
    );
  });

  test("a dry-run registry is on this machine, above port 5000", async () => {
    for (const elsewhere of [
      "https://registry.npmjs.org/",
      "http://192.0.2.1:55871/",
      "http://127.0.0.1:4873/",
    ]) {
      const result = await releasePack("protocol", ["--dry-run"], elsewhere);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(
        `P2PARTY_DRY_RUN_REGISTRY=${elsewhere} is not http://127.0.0.1:<port above 5000>/`,
      );
    }
  });

  test("a dry run's tarball is named as one, and the CDN scripts refuse it", async () => {
    try {
      const result = await releasePack("protocol", ["--dry-run"]);
      expect(result.status).toBe(0);
      expect(result.stdout).toContain("DRY RUN against");
      expect(result.stdout).toMatch(/Uncompressed tar SHA-512: [0-9a-f]{128}/u);
      expect(
        readdirSync(clone)
          .filter((file) => file.includes(".tgz"))
          .sort(),
      ).toEqual([protocolTarball, `${protocolTarball}.sha512`]);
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
              P2PARTY_RELEASE_TARBALL: join(clone, protocolTarball),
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

describe("release:pack reads the packages it uses from npm", () => {
  // The registry and release downloads a dry run reads, served from a folder
  // laid out as GitHub's (scripts/releaseMirror.mjs).
  const port = 55872;
  const registry = `http://127.0.0.1:${port}/`;
  let folder: string;
  let server: { close: () => void; closeAllConnections: () => void };

  /** A tarball of `name` at `version` under its release name, with a
   * .sha512 of `claimed` bytes (its own by default). */
  const release = (
    name: string,
    claimed?: string,
    version = workspaceVersion(name),
  ) => {
    const tag = join(folder, `${name}-v${version}`);
    const tree = join(work, `tree-${name}`);
    mkdirSync(join(tree, "package"), { recursive: true });
    writeFileSync(
      join(tree, "package", "package.json"),
      JSON.stringify({ name: `@p2party/${name}`, version }),
    );
    mkdirSync(tag, { recursive: true });
    const file = join(tag, `p2party-${name}-${version}.tgz`);
    execFileSync("tar", ["-czf", file, "-C", tree, "package"]);
    const digest = createHash("sha512")
      .update(claimed ?? readFileSync(file))
      .digest("hex");
    writeFileSync(
      `${file}.sha512`,
      `${digest}  p2party-${name}-${version}.tgz\n`,
    );
  };

  beforeAll(async () => {
    folder = join(work, "mirror");
    mkdirSync(folder);
    const { serveMirror } = (await import(
      // @ts-expect-error: a script of the repository, not a typed module
      "../../scripts/releaseMirror.mjs"
    )) as {
      serveMirror: (
        folder: string,
        port: number,
      ) => Promise<{ close: () => void; closeAllConnections: () => void }>;
    };
    server = await serveMirror(folder, port);
    // net uses crypto and protocol: release:pack wants both tagged here.
    for (const tag of [
      `crypto-v${cryptoVersion}`,
      `protocol-v${protocolVersion}`,
    ])
      git(clone, "tag", tag);
  });
  afterAll(() => {
    // Its kept-alive connections would hold a timer past the file.
    server?.closeAllConnections();
    server?.close();
    for (const tag of [
      `crypto-v${cryptoVersion}`,
      `protocol-v${protocolVersion}`,
    ])
      git(clone, "tag", "--delete", tag);
  });

  test("a dependency npm does not have stops it before the build", async () => {
    release("crypto");
    const result = await releasePack("net", ["--dry-run"], registry);
    expect(result.status).not.toBe(0);
    expect(result.stdout).toContain(
      `@p2party/crypto ${cryptoVersion}: ${registry} and its GitHub release hold the same tarball`,
    );
    expect(result.stderr).toContain(
      `@p2party/protocol ${protocolVersion} is not on ${registry}: publish it first`,
    );
    expect(result.stdout).not.toContain("[3/7]");
  });

  test("a dependency whose npm bytes are not its GitHub release's stops it", async () => {
    release("protocol", "another tarball");
    const result = await releasePack("net", ["--dry-run"], registry);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(
      /holds @p2party\/protocol \d+\.\d+\.\d+ as sha512-\S+, but its GitHub release's \.sha512 is sha512-/u,
    );
    expect(result.stdout).not.toContain("[3/7]");
  });

  test("a dependency of another repository is checked against that repository's release", async () => {
    // The wallet uses @p2party/ledger-client, released from p2party-server:
    // the mirror serves a release asset only at its own repository's path.
    const wanted = (
      JSON.parse(
        readFileSync(join(clone, "packages/wallet/package.json"), "utf8"),
      ) as { dependencies: Record<string, string> }
    ).dependencies["@p2party/ledger-client"]!;
    expect(wanted).toMatch(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u);
    release("ledger-client", "another tarball", wanted);
    const asset = `releases/download/ledger-client-v${wanted}/p2party-ledger-client-${wanted}.tgz.sha512`;
    expect(
      (await fetch(`${registry}p2party/p2party-server/${asset}`)).status,
    ).toBe(200);
    expect((await fetch(`${registry}p2party/p2party-js/${asset}`)).status).toBe(
      404,
    );
    const result = await releasePack("wallet", ["--dry-run"], registry);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(
      new RegExp(
        `holds @p2party/ledger-client ${wanted.replaceAll(".", "\\.")} as sha512-\\S+, but its GitHub release's \\.sha512 is sha512-`,
        "u",
      ),
    );
    expect(result.stdout).not.toContain("[3/7]");
  });

  test("a crypto tarball npm serves with other bytes than it names stops the build", async () => {
    // npm's record and the GitHub release agree on each tarball, and npm
    // serves protocol's, but other bytes for crypto's: the WASM a dependent
    // builds @p2party/crypto with is read from that tarball.
    const named = "the tarball npm names";
    const hex = createHash("sha512").update(named).digest("hex");
    const record = (short: string, origin: string) => ({
      name: `@p2party/${short}`,
      "dist-tags": { latest: workspaceVersion(short) },
      versions: {
        [workspaceVersion(short)]: {
          name: `@p2party/${short}`,
          version: workspaceVersion(short),
          dist: {
            tarball: `${origin}/${short}.tgz`,
            integrity: `sha512-${Uint8Array.fromHex(hex).toBase64()}`,
          },
        },
      },
    });
    const registry = Bun.serve({
      port: 57874,
      hostname: "127.0.0.1",
      fetch: (request) => {
        const { pathname, origin } = new URL(request.url);
        const short = /^\/@p2party\/(crypto|protocol)$/u.exec(
          decodeURIComponent(pathname),
        )?.[1];
        if (short) return Response.json(record(short, origin));
        if (pathname === "/protocol.tgz") return new Response(named);
        if (pathname === "/crypto.tgz") return new Response("other bytes");
        if (pathname.endsWith(".tgz.sha512"))
          return new Response(`${hex}  ${pathname.split("/").at(-1)}\n`);
        return new Response("not here", { status: 404 });
      },
    });
    try {
      const result = await releasePack(
        "net",
        ["--dry-run"],
        "http://127.0.0.1:57874/",
      );
      expect(result.status).not.toBe(0);
      expect(result.stdout).toContain("[3/7]");
      expect(result.stderr).toContain(
        `crypto.tgz is not the tarball of @p2party/crypto ${cryptoVersion} that npm and its GitHub release name`,
      );
    } finally {
      await registry.stop(true);
      restore();
    }
  });

  test("a dependency npm lists but does not serve yet stops it", async () => {
    // npm lists a new version before its tarball answers: a registry whose
    // record and GitHub release agree, and whose tarball is a 404.
    const bytes = "the tarball";
    const hex = createHash("sha512").update(bytes).digest("hex");
    const listing = Bun.serve({
      port: 55873,
      hostname: "127.0.0.1",
      fetch: (request) => {
        const { pathname, origin } = new URL(request.url);
        if (decodeURIComponent(pathname) === "/@p2party/crypto")
          return Response.json({
            name: "@p2party/crypto",
            "dist-tags": { latest: cryptoVersion },
            versions: {
              [cryptoVersion]: {
                name: "@p2party/crypto",
                version: cryptoVersion,
                dist: {
                  tarball: `${origin}/not-served-yet.tgz`,
                  integrity: `sha512-${Uint8Array.fromHex(hex).toBase64()}`,
                },
              },
            },
          });
        if (
          pathname ===
          `/p2party/p2party-js/releases/download/crypto-v${cryptoVersion}/p2party-crypto-${cryptoVersion}.tgz.sha512`
        )
          return new Response(`${hex}  p2party-crypto-${cryptoVersion}.tgz\n`);
        return new Response("not yet", { status: 404 });
      },
    });
    try {
      const result = await releasePack(
        "net",
        ["--dry-run"],
        "http://127.0.0.1:55873/",
      );
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(
        `lists @p2party/crypto ${cryptoVersion} but does not serve its tarball yet (HTTP 404)`,
      );
      expect(result.stdout).not.toContain("[3/7]");
    } finally {
      await listing.stop(true);
    }
  });

  test("a dry run of a package with dependencies needs the registry", async () => {
    const result = await releasePack("net", ["--dry-run"]);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("set P2PARTY_DRY_RUN_REGISTRY");
  });
});
