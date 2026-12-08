#!/usr/bin/env node
// Build, check and pack one @p2party package for its GitHub release:
//
//   npm run release:pack -w @p2party/<name>
//
// It writes p2party-<name>-<version>.tgz and p2party-<name>-<version>.tgz.sha512
// (sha512sum's format) to the repository root, for the release tagged
// <name>-v<version>. It tags, releases and uploads nothing. docs/releasing.md
// is the whole procedure.
//
// The package is built from its commit, archived into a fresh tree, and
// staged and checked in another:
// - committed bytes: nothing in the package's folder, scripts/, the root
//   package.json, lock, tsconfig.json, .npmrc or LICENSE.md differs from the
//   commit or is untracked when it starts. It then builds the packages, and
//   stages the files, from `git archive` of HEAD's commit, never from the
//   working tree: neither an edit made while it runs nor a package file git
//   is told not to look at (skip-worktree) reaches the tarball, and the
//   staged files are the ones the commit holds (packageStage.mjs). The
//   tooling itself runs from the checkout: this script and what it imports,
//   the crypto build's source pins (packages/crypto/scripts/), the
//   package.json files it reads and node_modules. git reports no edit to a
//   file marked skip-worktree or assume-unchanged, so such a mark on a file
//   of scripts/, packages/*/scripts/ or a package.json stops it before it
//   builds anything. A committed file the build rewrites (the crypto build
//   writes a new WASM's SRI) is copied to the working tree, to commit, and
//   stops it before packing;
// - release order: it names each package it uses by exact version; each
//   @p2party package of this repository it uses is released at that version
//   (its tag exists here), and that package's folder has not changed between
//   the tag and the commit, so the bytes a dependent installs are the ones
//   it was tested against;
// - each @p2party package it uses, of this repository or of the one
//   RELEASED_ELSEWHERE names, is on npm at that version, npm serves its
//   tarball, and npm's dist.integrity of it is the SHA-512 its GitHub
//   release's .sha512 gives;
// - the documentation names no other released version of this package;
// - @p2party/crypto: Node 26, Emscripten 7.0.1 and every source pin; the
//   production WASM is compiled, its SRI written into the loader and the
//   README, and its provenance and glue checked;
// - the runtime modules import only their own files, Node built-ins and the
//   packages they declare; only @p2party/crypto embeds the WASM pin;
// - an application installs the package's dependencies from npm, each
//   @p2party one with that same SHA-512; every entry then loads by name,
//   offline, and has its public names;
//   @p2party/session also makes an identity offline and runs the standalone
//   example;
// - the tarball holds exactly the staged files, and its declarations
//   type-check strictly in an application without the checkout's types.
//
// --dry-run rehearses a release: it writes p2party-<name>-<version>.dry-run.tgz
// and its .sha512, which the release jobs and the CDN upload refuse. Only a
// dry run may set P2PARTY_DRY_RUN_REGISTRY, a registry on this machine
// (scripts/releaseMirror.mjs) that it reads in place of npm and of the p2party
// GitHub release downloads (docs/releasing.md). The tarball
// itself is the same either way: it names its dependencies by version.
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire, isBuiltin } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import ts from "typescript";

import { consumers, publicNames } from "./packageConsumers.mjs";
import { validatePackageDeclarations } from "./packageDeclarations.mjs";
import {
  DRY_RUN,
  EXACT_VERSION,
  GITHUB,
  NPM_REGISTRY,
  PACKAGES,
  RELEASED_ELSEWHERE,
  cdnDirectory,
  dryRunRegistry,
  dryRunTarballName,
  integrityOfHex,
  isBuilt,
  packageRoot,
  projectRoot,
  releaseManifest,
  releaseTag,
  releaseUrl,
  shortName,
  stagePackage,
  tarballName,
} from "./packageStage.mjs";

const require = createRequire(import.meta.url);
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const bun = process.platform === "win32" ? "bun.exe" : "bun";
const sourceDateEpoch = process.env.SOURCE_DATE_EPOCH ?? "0";
const expectedNodeMajor = 26;
const expectedEmscriptenVersion = "7.0.1";

const fail = (message) => {
  throw new Error(`release validation failed: ${message}`);
};

const run = (command, args, options = {}) =>
  execFileSync(command, args, {
    cwd: options.cwd ?? projectRoot,
    env: { ...process.env, SOURCE_DATE_EPOCH: sourceDateEpoch, ...options.env },
    maxBuffer: 64 * 1024 * 1024,
    stdio: options.capture ? ["ignore", "pipe", "inherit"] : "inherit",
    encoding: options.capture ? "utf8" : undefined,
  });
const git = (...args) =>
  execFileSync("git", args, { cwd: projectRoot, encoding: "utf8" }).trim();

const sha512 = (bytes) => createHash("sha512").update(bytes).digest("hex");
const sri = (bytes) =>
  `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
const escape = (text) => text.replace(/[.*+?^${}()|[\]\\/]/gu, "\\$&");
/** The registry this run reads: npm, or a dry run's on this machine. */
const registry = dryRunRegistry() ?? NPM_REGISTRY;
/** Where this run downloads a release asset: GitHub, or in a dry run, the
 * dry run's registry. */
const downloaded = (url) =>
  registry !== NPM_REGISTRY && url.startsWith(`${GITHUB}/p2party/`)
    ? `${registry}${url.slice(`${GITHUB}/`.length)}`
    : url;

// ------------------------------------------------------------- the package

const manifestPath = path.resolve("package.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const name = shortName(manifest.name ?? "");
if (
  !manifest.name?.startsWith("@p2party/") ||
  !PACKAGES.includes(name) ||
  path.dirname(manifestPath) !== packageRoot(name)
)
  fail(
    `run this in a package: npm run release:pack -w @p2party/<name>, one of ${PACKAGES.join(", ")}`,
  );
const { version } = manifest;
const tag = releaseTag(manifest.name, version);
const built = isBuilt(manifest);
const isCrypto = name === "crypto";
/** The commit this release is built from, fixed when it starts. */
const commit = git("rev-parse", "HEAD^{commit}");

// --------------------------------------------------------- committed bytes

/**
 * What a release is built from besides the folders of the packages it uses
 * (assertReleaseOrder): the package's own folder, the release tooling, the
 * root manifest, lock and TypeScript settings, and the license every
 * tarball carries.
 */
const RELEASE_INPUTS = [
  `packages/${name}`,
  "scripts",
  "package.json",
  "package-lock.json",
  "tsconfig.json",
  ".npmrc",
  "LICENSE.md",
];

/**
 * A release ships committed bytes only: nothing modified, staged or
 * untracked in its inputs when it starts, so the tarball is what the
 * checkout shows. The packages are built and staged from the commit
 * archived (archiveCommit), so nothing changed later in them, nor a package
 * file git does not look at, reaches it. A file .gitignore hides is never
 * staged (packageStage.mjs). The tooling runs from the checkout; see
 * assertToolingWatched.
 */
const assertCommitted = (when) => {
  const dirty = git(
    "status",
    "--porcelain",
    "--untracked-files=all",
    "--",
    ...RELEASE_INPUTS,
  );
  if (dirty)
    fail(
      `${when}, these release inputs differ from the commit; commit them, or remove them, and run release:pack again:\n${dirty}`,
    );
};

/**
 * What the release runs from the checkout, not from the archive: this
 * script and every module it imports (scripts/), the crypto build's source
 * pins (cryptoSourcePins.cjs, with the other build scripts of
 * packages/<name>/scripts/), and the package.json files it reads its
 * names, versions and workspaces from. (A pathspec's `*` matches `/`
 * too.)
 */
const CHECKOUT_TOOLING = [
  "scripts",
  "packages/*/scripts/*",
  "packages/*/package.json",
  "package.json",
];

/**
 * git reports no change to a tracked file marked skip-worktree (`S` in
 * `git ls-files -v`) or assume-unchanged (a lowercase letter), so
 * assertCommitted cannot see an edit to one, and the archive does not hold
 * the tooling the release runs. A mark on any file of CHECKOUT_TOOLING
 * stops it before it builds anything.
 */
const assertToolingWatched = () => {
  const marked = execFileSync(
    "git",
    ["ls-files", "-v", "-z", "--", ...CHECKOUT_TOOLING],
    { cwd: projectRoot, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  )
    .split("\0")
    .filter((line) => /^(?:S|[a-z]) /u.test(line))
    .map((line) => line.slice(2));
  if (marked.length > 0)
    fail(
      `git is told not to look at these files of the release tooling, which runs from the checkout, so an edit to one would go unseen: ${marked.join(", ")}. Clear the mark (git update-index --no-skip-worktree --no-assume-unchanged <file>) and run release:pack again`,
    );
};

/** Each entry of the commit's tree: its mode, type, object and path. */
const commitTree = () =>
  execFileSync("git", ["ls-tree", "-r", "-z", commit], {
    cwd: projectRoot,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
    .split("\0")
    .filter(Boolean)
    .map((line) => {
      const [mode, type, object] = line.slice(0, line.indexOf("\t")).split(" ");
      return { mode, type, object, file: line.slice(line.indexOf("\t") + 1) };
    });

/**
 * Write the commit into `sourceRoot` with `git archive`, the tree every
 * build, check and stage of the release reads. A submodule, which an archive
 * leaves empty, links to the checkout's repository: the crypto build
 * archives libsodium from it at the commit its pins name. node_modules links
 * to the checkout's packages, and its @p2party names to the archived
 * packages, so a package builds against what the commit holds.
 */
const archiveCommit = () => {
  mkdirSync(sourceRoot);
  const archive = path.join(releaseRoot, "source.tar");
  run("git", ["archive", "--format=tar", `--output=${archive}`, commit]);
  run("tar", ["-xf", archive, "-C", sourceRoot]);
  rmSync(archive);
  for (const { type, file } of commitTree())
    if (type === "commit") {
      rmSync(path.join(sourceRoot, file), { recursive: true, force: true });
      symlinkSync(path.join(projectRoot, file), path.join(sourceRoot, file));
    }
  const modules = path.join(projectRoot, "node_modules");
  const linked = path.join(sourceRoot, "node_modules");
  mkdirSync(path.join(linked, "@p2party"), { recursive: true });
  for (const entry of readdirSync(modules))
    if (entry !== "@p2party")
      symlinkSync(path.join(modules, entry), path.join(linked, entry));
  for (const entry of readdirSync(path.join(modules, "@p2party")))
    symlinkSync(
      PACKAGES.includes(entry)
        ? path.join(sourceRoot, "packages", entry)
        : realpathSync(path.join(modules, "@p2party", entry)),
      path.join(linked, "@p2party", entry),
    );
};

/**
 * The build rewrote no file of the commit. The crypto build writes a new
 * WASM's SRI into the loader and the README: a file it rewrote is copied to
 * the working tree, where the checkout still holds the commit's, to commit
 * before running release:pack again.
 */
const assertSourceUnchanged = () => {
  const files = commitTree().filter(({ type }) => type === "blob");
  const present = files.filter(({ file }) =>
    existsSync(path.join(sourceRoot, file)),
  );
  const hashes = execFileSync(
    "git",
    ["hash-object", "--no-filters", "--stdin-paths"],
    {
      cwd: projectRoot,
      encoding: "utf8",
      input: present.map(({ file }) => path.join(sourceRoot, file)).join("\n"),
      maxBuffer: 64 * 1024 * 1024,
    },
  )
    .trim()
    .split("\n");
  const rewritten = present.filter(
    ({ object }, index) => hashes[index] !== object,
  );
  const removed = files.filter((file) => !present.includes(file));
  if (rewritten.length === 0 && removed.length === 0) return;
  const copied = [];
  for (const { file, object } of rewritten) {
    const checkout = path.join(projectRoot, file);
    const unchanged =
      existsSync(checkout) &&
      git("hash-object", "--no-filters", checkout) === object;
    if (!unchanged) continue;
    copyFileSync(path.join(sourceRoot, file), checkout);
    copied.push(file);
  }
  fail(
    `the build rewrote files of the commit${copied.length > 0 ? `; the working tree now holds the rewritten ${copied.join(", ")}: commit them and run release:pack again` : ""}:\n${[
      ...rewritten.map(({ file }) => `rewritten ${file}`),
      ...removed.map(({ file }) => `removed ${file}`),
    ].join("\n")}`,
  );
};

// ----------------------------------------------------------- release order

const tagExists = (candidate) => {
  try {
    git("rev-parse", "--quiet", "--verify", `refs/tags/${candidate}^{commit}`);
    return true;
  } catch {
    return false;
  }
};

/** Each runtime dependency; for an @p2party one, its GitHub release asset. */
const describeDependencies = (pkg) =>
  Object.entries(pkg.dependencies ?? {}).map(([dependency, wanted]) => {
    if (!dependency.startsWith("@p2party/"))
      return { name: dependency, version: wanted };
    const short = shortName(dependency);
    const workspace = PACKAGES.includes(short) ? short : undefined;
    if (!workspace && !RELEASED_ELSEWHERE[short])
      fail(
        `${manifest.name} uses ${dependency}, which neither this repository nor one RELEASED_ELSEWHERE names (scripts/releaseNames.mjs) releases`,
      );
    return {
      name: dependency,
      version: wanted,
      workspace,
      release: releaseUrl(dependency, wanted),
    };
  });
const dependencies = describeDependencies(releaseManifest(manifest));

// A dependency's declarations may import a workspace the package itself
// does not use (for example transfers -> rooms -> session).
const dependenciesForBuild = () => {
  const needed = new Map(dependencies.map((dep) => [dep.name, dep]));
  for (const dep of needed.values()) {
    if (!dep.workspace) continue;
    const pkg = JSON.parse(
      readFileSync(
        path.join(sourceRoot, "packages", dep.workspace, "package.json"),
        "utf8",
      ),
    );
    for (const child of describeDependencies(pkg).filter((d) => d.workspace)) {
      const known = needed.get(child.name);
      if (known && known.version !== child.version)
        fail(
          `${pkg.name} requires ${child.name} ${child.version}, but the build uses ${known.version}`,
        );
      if (!known) needed.set(child.name, child);
    }
  }
  return [...needed.values()].sort(
    (a, b) => PACKAGES.indexOf(a.workspace) - PACKAGES.indexOf(b.workspace),
  );
};

const assertReleaseOrder = (required) => {
  for (const dependency of required) {
    if (!EXACT_VERSION.test(dependency.version))
      fail(
        `${manifest.name} names ${dependency.name} ${dependency.version}; a release names each dependency by its exact version`,
      );
    if (!dependency.workspace) continue;
    const workspaceVersion = JSON.parse(
      readFileSync(
        path.join(sourceRoot, "packages", dependency.workspace, "package.json"),
        "utf8",
      ),
    ).version;
    if (workspaceVersion !== dependency.version)
      fail(
        `${manifest.name} names ${dependency.name} ${dependency.version}, but packages/${dependency.workspace} is ${workspaceVersion}`,
      );
    const dependencyTag = releaseTag(dependency.name, dependency.version);
    if (!tagExists(dependencyTag))
      fail(
        `${dependency.name} ${dependency.version} is not released (no tag ${dependencyTag}); release it first`,
      );
    // The folder at the tag and at the commit: the working tree is not
    // built from.
    const changed = git(
      "diff",
      "--name-only",
      dependencyTag,
      commit,
      "--",
      `packages/${dependency.workspace}`,
    );
    if (changed)
      fail(
        `packages/${dependency.workspace} changed since ${dependencyTag}: release a new version of ${dependency.name} and move ${manifest.name} to it first\n${changed}`,
      );
  }
  if (tagExists(tag) && git("rev-parse", `${tag}^{commit}`) !== commit)
    fail(`${tag} already names another commit`);
};

// ------------------------------------------------------------ npm and GitHub

/** The hex SHA-512 a release asset's .sha512 gives. */
const releaseSha512 = async (url) => {
  const response = await fetch(`${downloaded(url)}.sha512`);
  if (!response.ok)
    fail(`${url}.sha512 answered HTTP ${String(response.status)}`);
  const [hex] = (await response.text()).trim().split(/\s+/u);
  if (!/^[0-9a-f]{128}$/u.test(hex ?? ""))
    fail(`${url}.sha512 holds no SHA-512`);
  return hex;
};

/**
 * npm's dist of `name` at `version` on this run's registry (its integrity
 * and tarball URL), or undefined when the registry has no such package or
 * version (E404). Any other answer stops the run: a registry that cannot be
 * read is not one without the package.
 */
const npmDist = (name, version) => {
  const result = spawnSync(
    npm,
    [
      "view",
      `${name}@${version}`,
      "dist",
      "--json",
      `--registry=${registry}`,
      `--@p2party:registry=${registry}`,
    ],
    {
      cwd: releaseRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        npm_config_cache: path.join(releaseRoot, "npm-cache"),
      },
    },
  );
  let answer;
  try {
    answer = JSON.parse(result.stdout || "null");
  } catch {
    fail(`npm view ${name}@${version} answered: ${result.stdout}`);
  }
  if (result.status !== 0) {
    if (answer?.error?.code === "E404") return undefined;
    fail(
      `npm view ${name}@${version} failed: ${answer?.error?.summary ?? result.stderr}`,
    );
  }
  const dist = Array.isArray(answer) ? answer[0] : answer;
  if (
    typeof dist?.integrity !== "string" ||
    !dist.integrity.startsWith("sha512-") ||
    typeof dist.tarball !== "string"
  )
    fail(`npm view ${name}@${version} gave no SHA-512 integrity and tarball`);
  return dist;
};

/**
 * Each @p2party package this one uses is on npm at the version it names, and
 * npm holds the bytes of its GitHub release: dist.integrity is the SHA-512 of
 * the release's .sha512. Recorded for the install check.
 */
const assertPublished = async (required) => {
  const used = required.filter(({ release }) => release);
  if (used.length > 0 && DRY_RUN && registry === NPM_REGISTRY)
    fail(
      "a dry run of a package that uses other @p2party packages reads them from a registry on this machine: set P2PARTY_DRY_RUN_REGISTRY (scripts/releaseMirror.mjs)",
    );
  for (const dependency of used) {
    const dist = npmDist(dependency.name, dependency.version);
    if (!dist)
      fail(
        `${dependency.name} ${dependency.version} is not on ${registry}: publish it first (docs/releasing.md)`,
      );
    const { integrity } = dist;
    const released = integrityOfHex(await releaseSha512(dependency.release));
    if (integrity !== released)
      fail(
        `${registry} holds ${dependency.name} ${dependency.version} as ${integrity}, but its GitHub release's .sha512 is ${released}`,
      );
    // npm lists a version before it serves the tarball: minutes, for a new
    // package's first one.
    const served = await fetch(dist.tarball).catch(() => undefined);
    await served?.body?.cancel();
    if (!served?.ok)
      fail(
        `${registry} lists ${dependency.name} ${dependency.version} but does not serve its tarball yet (${served ? `HTTP ${String(served.status)}` : "no answer"}): npm takes some minutes to serve a new version; run release:pack again shortly`,
      );
    dependency.integrity = integrity;
    dependency.tarball = dist.tarball;
    console.log(
      `${dependency.name} ${dependency.version}: ${registry} and its GitHub release hold the same tarball (${integrity})`,
    );
  }
};

/**
 * The WASM of the @p2party/crypto release this package uses, read from its
 * tarball on npm, which must hold the bytes npm and the GitHub release agree
 * on (assertPublished). The WASM is a build output, not committed: this
 * release builds @p2party/crypto for its declarations only, and that build
 * copies the WASM it ships beside them.
 */
const releasedWasm = async (dependency) => {
  const response = await fetch(dependency.tarball).catch(() => undefined);
  if (!response?.ok)
    fail(
      `${dependency.tarball} answered ${response ? `HTTP ${String(response.status)}` : "nothing"}`,
    );
  const bytes = Buffer.from(await response.arrayBuffer());
  if (sri(bytes) !== dependency.integrity)
    fail(
      `${dependency.tarball} is not the tarball of ${dependency.name} ${dependency.version} that npm and its GitHub release name`,
    );
  return execFileSync("tar", ["-xzOf", "-", "package/lib/libcrypto.wasm"], {
    input: bytes,
    maxBuffer: 64 * 1024 * 1024,
  });
};

// ----------------------------------------------------------- documentation

/**
 * The documentation names no released version of this package but this one.
 * The released versions are the headings of the package's CHANGELOG, so a
 * toolchain pin (Node 26.14.0, Emscripten 7.0.1) or another package's
 * version cannot fire it: only a reference that names this package does
 * (`@p2party/crypto 0.1.0`, `crypto@0.1.0`, `crypto-v0.1.0`,
 * `p2party-crypto-0.1.0.tgz`). The files that record history are exempt.
 */
const validateDocumentedVersions = () => {
  const changelog = path.join(source, "CHANGELOG.md");
  if (!existsSync(changelog)) fail(`packages/${name}/CHANGELOG.md is missing`);
  const released = new Set(
    [...readFileSync(changelog, "utf8").matchAll(/^## \[([^\]]+)\]/gmu)].map(
      ([, heading]) => heading,
    ),
  );
  if (!released.has(version))
    fail(`packages/${name}/CHANGELOG.md has no heading for ${version}`);
  released.delete(version);
  if (released.size === 0) return;
  const versions = [...released].map(escape).join("|");
  const stale = new RegExp(
    `(?:@p2party\\/${escape(name)}\`?(?:@|\\s+|"\\s*:\\s*")|(?<![\\w-])${escape(name)}@|(?<![\\w-])${escape(name)}-v|p2party-${escape(name)}-)(${versions})(?!\\d|\\.\\d|-)`,
    "gu",
  );
  const history = [
    "CHANGELOG.md",
    "packages/*/CHANGELOG.md",
    "docs/design-decisions-and-security-findings.md",
    "docs/protocol-evolution-decision-log.md",
    "docs/HANDOFF.md",
    "docs/e2e/**",
    "docs/rendezvous-prior-art-delta-2026-09.md",
    "docs/rendezvous-latency-2026-09/**",
    "research/**",
    "packages/crypto/libsodium/**",
    "packages/crypto/src/vendor/**",
  ];
  const documentation = git("ls-tree", "-r", "--name-only", "-z", commit)
    .split("\0")
    .filter(
      (file) =>
        file.endsWith(".md") &&
        !history.some((pattern) => path.posix.matchesGlob(file, pattern)),
    );
  for (const relative of documentation) {
    const absolute = path.join(sourceRoot, relative);
    if (!existsSync(absolute)) continue;
    readFileSync(absolute, "utf8")
      .split("\n")
      .forEach((line, index) => {
        for (const [, stray] of line.matchAll(stale))
          fail(
            `${relative}:${index + 1} names ${manifest.name} ${stray}, but this release is ${version}: ${line.trim()}`,
          );
      });
  }
};

// --------------------------------------------------------- @p2party/crypto

const cryptoSourcePins = require(
  path.join(packageRoot("crypto"), "scripts", "cryptoSourcePins.cjs"),
);

const validateCryptoProvenance = (provenance, wasmBytes) => {
  const pins = cryptoSourcePins;
  const sources = provenance.sources ?? {};
  const checks = [
    [provenance.schemaVersion === 2, "an unsupported schema version"],
    [
      sources.libsodium?.commit === pins.LIBSODIUM_COMMIT,
      "an unexpected libsodium commit",
    ],
    [
      sources.libsodium?.tree === pins.LIBSODIUM_TREE,
      "an unexpected libsodium tree",
    ],
    [
      sources.libsodium?.configuredBuild === true,
      "no configured libsodium build",
    ],
    [
      sources.hqc?.version === "v5.1.0" &&
        sources.hqc?.parameterSet === "HQC-5" &&
        sources.hqc?.backend === "portable-c" &&
        sources.hqc?.wasm32Patch ===
          "BITMASK uses UINT64_C(1) to shift by 37 bits" &&
        sources.hqc?.commit === pins.HQC_COMMIT &&
        sources.hqc?.sourceTreeSha512 === pins.HQC_SOURCE_TREE_SHA512 &&
        sources.hqc?.wrapperSha512 === pins.HQC_WRAPPER_SHA512 &&
        JSON.stringify(sources.hqc?.replacedFiles) ===
          JSON.stringify({
            "src/ref/gf2x.c": {
              file: "hqc5_gf2x.c",
              sha512: pins.HQC_GF2X_REPLACEMENT_SHA512,
            },
          }),
      "an unexpected HQC implementation or wrapper",
    ],
    [
      sources.mlkemNative?.commit === pins.MLKEM_NATIVE_COMMIT,
      "an unexpected mlkem-native commit",
    ],
    [
      sources.mlkemNative?.sourceTreeSha512 ===
        pins.MLKEM_NATIVE_SOURCE_TREE_SHA512,
      "an unexpected mlkem-native source-tree digest",
    ],
    [
      sources.mlkemNative?.wrapperSha512 === pins.MLKEM_WRAPPER_SHA512,
      "an unexpected ML-KEM wrapper digest",
    ],
    [
      JSON.stringify(sources.mlkemNative?.parameterSets) ===
        JSON.stringify([512, 768, 1024]),
      "not every ML-KEM parameter set",
    ],
    [
      sources.mlkemNative?.multilevel?.shared === 768,
      "an unexpected shared ML-KEM build",
    ],
    [
      JSON.stringify(sources.mlkemNative?.multilevel?.noShared) ===
        JSON.stringify([512, 1024]),
      "unexpected no-shared ML-KEM builds",
    ],
    [provenance.build?.mode === "production", "no production build"],
    [provenance.build?.linkTimeOptimization === false, "LTO enabled"],
    [provenance.build?.publicSodiumApi === true, "no public libsodium API use"],
    // Exact: a provenance file made by a compiler installed another way
    // ("7.0.1-git") would otherwise pass here and fail later, at the bytes.
    [
      provenance.toolchain?.emscripten === expectedEmscriptenVersion,
      `Emscripten ${String(provenance.toolchain?.emscripten)}, not exactly ${expectedEmscriptenVersion}`,
    ],
    [
      provenance.artifact?.bytes === wasmBytes.byteLength,
      "a wrong WASM byte length",
    ],
    [provenance.artifact?.sha512 === sha512(wasmBytes), "a wrong WASM SHA-512"],
    [provenance.artifact?.sri === sri(wasmBytes), "a wrong WASM SRI"],
  ];
  for (const [ok, problem] of checks)
    if (!ok) fail(`the crypto provenance has ${problem}`);
};

/** The generated glue and the WASM are one pair, with every export. */
const GLUE_EXPORTS = [
  "_crypto_init",
  "_cpace_ristretto255_from_hash",
  "_cpace_ristretto255_scalarmult",
  "_cpace_ristretto255_scalar_random",
  "_x25519_keypair",
  "_x25519_dh",
  "_hkdf_sha512_extract",
  "_hkdf_sha512_expand",
  "_encrypt_chachapoly_symmetric",
  "_decrypt_chachapoly_symmetric",
  "_receive_message_with_key",
  "_mlkem512_keypair",
  "_mlkem512_encaps",
  "_mlkem512_decaps",
  "_hqc5_keypair",
  "_hqc5_encaps",
  "_hqc5_decaps",
  "_mlkem768_keypair",
  "_mlkem768_encaps",
  "_mlkem768_decaps",
  "_mlkem1024_keypair",
  "_mlkem1024_encaps",
  "_mlkem1024_decaps",
  "_fips202_shake256",
  "_fips202_sha3_256",
];

const validateWasmGlue = async (wasmBytes) => {
  const gluePath = path.join(source, "src", "libcrypto.js");
  delete require.cache[require.resolve(gluePath)];
  const factory = require(gluePath);
  const module = await factory({
    wasmBinary: wasmBytes,
    wasmMemory: new WebAssembly.Memory({ initial: 32, maximum: 16_384 }),
  });
  for (const exported of GLUE_EXPORTS)
    if (typeof module[exported] !== "function")
      fail(`the generated glue and WASM lack ${exported}`);
  if (module._crypto_init() !== 0)
    fail("the configured libsodium runtime did not initialize");
};

/**
 * The crypto README gives the WASM's CDN URL and SRI to a page that fetches
 * it itself. Both name one build, so they are rewritten as a pair, the way
 * updateWasmIntegrity rewrites the loader's pin: a stale SRI fails every load.
 */
const syncDocumentedWasm = (integrity) => {
  const readmePath = path.join(source, "README.md");
  const before = readFileSync(readmePath, "utf8");
  const url = `${cdnDirectory(manifest.name, version)}libcrypto.wasm`;
  const after = before
    .replace(
      /https:\/\/cdn\.p2party\.com\/crypto@[^/\s"'`)]+\/libcrypto\.wasm/gu,
      url,
    )
    .replace(/sha512-[A-Za-z0-9+/]{86}==/gu, integrity);
  if (!after.includes(url))
    fail("the crypto README has no CDN URL of the WASM to keep in sync");
  if (!after.includes(integrity))
    fail("the crypto README has no WASM SRI to keep in sync");
  // A rewrite stops the run before packing (assertSourceUnchanged), which
  // copies it to the working tree: commit it and run release:pack again.
  if (after !== before) {
    writeFileSync(readmePath, after);
    console.log(`Updated the crypto README's WASM URL and SRI: ${integrity}`);
  }
};

// ----------------------------------------------------------------- modules

/** Each file of a staged tree, with "/" separators, outside node_modules. */
const stagedFiles = (stageRoot) =>
  readdirSync(stageRoot, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) =>
      path
        .relative(stageRoot, path.join(entry.parentPath, entry.name))
        .split(path.sep)
        .join("/"),
    )
    .filter((file) => !file.startsWith("node_modules/"))
    .sort();

const exportTargets = (value) =>
  typeof value === "string"
    ? [value]
    : Object.values(value ?? {}).flatMap(exportTargets);

const validateModules = (stageRoot, released, integrity) => {
  for (const target of exportTargets(released.exports)) {
    if (!target.startsWith("./")) fail(`the export ${target} is not relative`);
    if (!existsSync(path.join(stageRoot, target)))
      fail(`the export ${target} is missing`);
  }
  const declared = new Set(Object.keys(released.dependencies ?? {}));
  for (const file of stagedFiles(stageRoot).filter((file) =>
    /\.m?js$/u.test(file),
  )) {
    const source = readFileSync(path.join(stageRoot, file), "utf8");
    if (!isCrypto && integrity && source.includes(integrity))
      fail(`${file} embeds the WASM pin, which only @p2party/crypto holds`);
    // A worker starts from a blob URL: the entry that starts it carries its
    // text, so a file of it would ship the worker twice.
    if (/\.worker\.js$/u.test(file))
      fail(`${file} is a worker, which the entry that starts it carries`);
    const { importedFiles } = ts.preProcessFile(source, true, true);
    for (const { fileName: specifier } of importedFiles) {
      if (specifier.startsWith("./") || specifier.startsWith("../")) continue;
      if (isBuiltin(specifier)) continue;
      const dependency = specifier
        .split("/")
        .slice(0, specifier.startsWith("@") ? 2 : 1)
        .join("/");
      if (!declared.has(dependency))
        fail(
          `${file} imports ${specifier}, which ${manifest.name} does not declare`,
        );
    }
  }
  if (!isCrypto) return;
  const bundle = readFileSync(
    path.join(stageRoot, "lib", "crypto.mjs"),
    "utf8",
  );
  if (!bundle.includes(version))
    fail(`lib/crypto.mjs does not embed its version ${version}`);
  if (!bundle.includes(integrity))
    fail("lib/crypto.mjs does not embed the WASM SRI");
  for (const exported of GLUE_EXPORTS)
    if (!bundle.includes(exported)) fail(`lib/crypto.mjs lacks ${exported}`);
  // The loader builds its CDN URL from the version constant, so no other
  // version may appear in one.
  for (const [, cdnVersion] of bundle.matchAll(
    /cdn\.p2party\.com\/crypto@([^/"'`\s]+)\/libcrypto\.wasm/gu,
  ))
    if (!cdnVersion.includes("${") && cdnVersion !== version)
      fail(`lib/crypto.mjs names CDN version ${cdnVersion}, not ${version}`);
};

// ----------------------------------------------------------------- loading

/**
 * Install the package's dependencies the way an application does: from npm
 * by exact version (in a dry run, the @p2party ones from its registry). Each
 * @p2party one must install as the tarball checked against its GitHub
 * release (assertPublished).
 */
const installDependencies = async (consumerRoot, stageRoot) => {
  writeFileSync(
    path.join(consumerRoot, "package.json"),
    `${JSON.stringify(
      {
        name: "release-consumer",
        private: true,
        type: "module",
        dependencies: Object.fromEntries(
          dependencies.map((dependency) => [
            dependency.name,
            dependency.version,
          ]),
        ),
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    path.join(consumerRoot, ".npmrc"),
    [`registry=${NPM_REGISTRY}`, `@p2party:registry=${registry}`, ""].join(
      "\n",
    ),
  );
  if (dependencies.length > 0)
    run(npm, ["install", "--ignore-scripts", "--no-audit", "--no-fund"], {
      cwd: consumerRoot,
      env: {
        npm_config_cache: path.join(path.dirname(consumerRoot), "npm-cache"),
      },
    });
  const lock = existsSync(path.join(consumerRoot, "package-lock.json"))
    ? JSON.parse(
        readFileSync(path.join(consumerRoot, "package-lock.json"), "utf8"),
      )
    : { packages: {} };
  for (const dependency of dependencies.filter(({ release }) => release)) {
    const locked = lock.packages[`node_modules/${dependency.name}`];
    if (locked?.version !== dependency.version)
      fail(
        `${dependency.name} installed as ${String(locked?.version)}, not ${dependency.version}`,
      );
    const expected =
      dependency.integrity ??
      integrityOfHex(await releaseSha512(dependency.release));
    if (locked.integrity !== expected)
      fail(
        `${dependency.name} ${dependency.version} installed as ${String(locked.integrity)}, not its GitHub release's ${expected}`,
      );
  }
  const installed = path.join(
    consumerRoot,
    "node_modules",
    ...manifest.name.split("/"),
  );
  mkdirSync(path.dirname(installed), { recursive: true });
  cpSync(stageRoot, installed, { recursive: true });
};

/** The installed dependencies by name, for the declaration check. */
const installedDependencies = (consumerRoot) => {
  const modules = path.join(consumerRoot, "node_modules");
  if (!existsSync(modules)) return {};
  return Object.fromEntries(
    readdirSync(modules)
      .filter((entry) => !entry.startsWith("."))
      .flatMap((entry) =>
        entry.startsWith("@")
          ? readdirSync(path.join(modules, entry)).map(
              (scoped) => `${entry}/${scoped}`,
            )
          : [entry],
      )
      .filter((dependency) => dependency !== manifest.name)
      .map((dependency) => [
        dependency,
        path.join(modules, ...dependency.split("/")),
      ]),
  );
};

/**
 * Import every entry by its name from the application, with the network
 * shut: a WASM that is not read from beside @p2party/crypto fails here.
 */
const validateLoading = (consumerRoot, released) => {
  const entries = Object.keys(
    typeof released.exports === "string"
      ? { ".": released.exports }
      : released.exports,
  ).filter((subpath) =>
    exportTargets(released.exports[subpath]).some((target) =>
      /\.m?js$/u.test(target),
    ),
  );
  const names = publicNames[name] ?? {};
  for (const subpath of entries)
    if (!names[subpath])
      fail(
        `the release check names no public names for ${manifest.name}${subpath.slice(1)}`,
      );
  const probe = `
globalThis.fetch = () => {
  throw new Error("a package loaded in a release check reached the network");
};
const names = ${JSON.stringify(names)};
for (const [subpath, expected] of Object.entries(names)) {
  const module = await import(${JSON.stringify(manifest.name)} + subpath.slice(1));
  for (const exported of expected)
    if (module[exported] === undefined)
      throw new Error(${JSON.stringify(manifest.name)} + subpath.slice(1) + " does not export " + exported);
}
${
  isCrypto
    ? `const { newKeyPair } = await import("@p2party/crypto");
const pair = await newKeyPair();
if (pair.publicKey.byteLength !== 32 || pair.secretKey.byteLength !== 64)
  throw new Error("a key pair made offline is malformed");`
    : ""
}${
    name === "session"
      ? `const { readFile } = await import("node:fs/promises");
const { createRequire } = await import("node:module");
const session = await import("@p2party/session");
const wasmBinary = await readFile(createRequire(import.meta.url).resolve("@p2party/crypto/libcrypto.wasm"));
for (const options of [{ wasmBinary }, undefined]) {
  const identity = await session.generateSessionIdentity(options);
  if (
    identity.ed25519PublicKey?.byteLength !== 32 ||
    identity.ed25519SecretKey?.byteLength !== 64 ||
    identity.x25519PublicKey?.byteLength !== 32 ||
    identity.x25519SecretKey?.byteLength !== 32 ||
    identity.x25519CrossSignature?.byteLength !== 64
  )
    throw new Error("a session identity made offline is malformed");
  identity.ed25519SecretKey.fill(0);
  identity.x25519SecretKey.fill(0);
}`
      : ""
  }
console.log("loaded");
`;
  writeFileSync(path.join(consumerRoot, "probe.mjs"), probe);
  const output = run(process.execPath, ["probe.mjs"], {
    cwd: consumerRoot,
    capture: true,
  });
  if (!output.includes("loaded")) fail("the entries did not load");
  if (name === "session") {
    // The example a reader runs first, against the installed packages.
    copyFileSync(
      path.join(sourceRoot, "examples", "standalone-e2ee.ts"),
      path.join(consumerRoot, "standalone-e2ee.ts"),
    );
    const example = run(bun, ["--no-env-file", "run", "standalone-e2ee.ts"], {
      cwd: consumerRoot,
      capture: true,
    });
    if (!/^OK\b/mu.test(example))
      fail("the standalone session example did not print OK");
  }
};

// -------------------------------------------------------------------- pack

const validatePackList = (packed, stageRoot, released, declarations) => {
  const listed = new Set(packed.files.map(({ path: file }) => file));
  const staged = stagedFiles(stageRoot);
  const required = [
    "package.json",
    "README.md",
    "API.md",
    "LICENSE.md",
    "CHANGELOG.md",
    ...exportTargets(released.exports).map((target) => target.slice(2)),
    ...(declarations?.retained ?? []),
  ];
  for (const file of required)
    if (!listed.has(file)) fail(`the tarball is missing ${file}`);
  for (const file of listed)
    if (!staged.includes(file)) fail(`the tarball unexpectedly holds ${file}`);
  for (const file of staged)
    if (!listed.has(file)) fail(`the tarball leaves out the staged ${file}`);
};

// --------------------------------------------------------------------- run

const releaseRoot = realpathSync(
  mkdtempSync(path.join(tmpdir(), `p2party-release-${name}-`)),
);
/** The commit, archived: what the release is built from (archiveCommit). */
const sourceRoot = path.join(releaseRoot, "source");
/** This package's folder in it. */
const source = path.join(sourceRoot, "packages", name);
try {
  const nodeMajor = Number.parseInt(process.versions.node, 10);
  if (nodeMajor !== expectedNodeMajor)
    fail(
      `Node ${expectedNodeMajor}.x is required; found ${process.versions.node}`,
    );

  console.log(
    `[1/7] ${manifest.name} ${version}: committed sources, release order and documentation`,
  );
  assertToolingWatched();
  assertCommitted("Before the build");
  archiveCommit();
  // The run's names and versions come from the package.json it started
  // from, which must be the commit's.
  if (
    !readFileSync(manifestPath).equals(
      readFileSync(path.join(source, "package.json")),
    )
  )
    fail(
      `packages/${name}/package.json is not the commit's, though git reports no change to it (is it marked skip-worktree or assume-unchanged?)`,
    );
  console.log(`Building from commit ${commit}, archived`);
  const buildDependencies = dependenciesForBuild();
  assertReleaseOrder(buildDependencies);
  await assertPublished(buildDependencies);
  validateDocumentedVersions();

  const loaderPath = path.join(
    sourceRoot,
    "packages",
    "crypto",
    "src",
    "wasmLoader.ts",
  );
  let integrity = readFileSync(loaderPath, "utf8").match(
    /sha512-[A-Za-z0-9+/]{86}==/u,
  )?.[0];
  let wasm;
  if (isCrypto) {
    console.log("[2/7] Compile the production WASM and pin its SRI");
    try {
      cryptoSourcePins.assertSourcePins(source);
    } catch (error) {
      fail(error.message);
    }
    const banner = run("emcc", ["--version"], { capture: true });
    if (
      !new RegExp(
        `\\b${escape(expectedEmscriptenVersion)}(?:-git)?\\b`,
        "u",
      ).test(banner)
    )
      fail(
        `Emscripten ${expectedEmscriptenVersion} is required; found ${banner.split("\n", 1)[0]}`,
      );
    run(npm, ["run", "--silent", "dist:wasm"], {
      cwd: source,
      env: { EM_CACHE: path.join(releaseRoot, "emscripten-cache") },
    });
    wasm = readFileSync(path.join(source, "src", "libcrypto.wasm"));
    validateCryptoProvenance(
      JSON.parse(
        readFileSync(
          path.join(source, "src", "libcrypto.provenance.json"),
          "utf8",
        ),
      ),
      wasm,
    );
    integrity = sri(wasm);
    if (!readFileSync(loaderPath, "utf8").includes(integrity))
      fail("the loader's SRI does not match the WASM just compiled");
    await validateWasmGlue(wasm);
    syncDocumentedWasm(integrity);
  } else console.log("[2/7] No WASM in this package");

  console.log("[3/7] Build into a fresh staging tree");
  const libDir = path.join(releaseRoot, "lib");
  if (built) {
    // The declarations are emitted against the built lib/ of the packages
    // this one uses, the released sources (release order, above).
    for (const dependency of buildDependencies.filter(
      ({ workspace }) => workspace,
    )) {
      const folder = path.join(sourceRoot, "packages", dependency.workspace);
      if (dependency.workspace === "crypto")
        writeFileSync(
          path.join(folder, "src", "libcrypto.wasm"),
          await releasedWasm(dependency),
        );
      run(npm, ["run", "--silent", "dist"], { cwd: folder });
    }
    run(npm, ["run", "--silent", "dist"], {
      cwd: source,
      env: { P2PARTY_OUTPUT_DIR: libDir },
    });
  }
  const stageRoot = path.join(releaseRoot, "package");
  const { manifest: released, declarations } = stagePackage({
    name: manifest.name,
    stageRoot,
    libDir,
    source: { root: sourceRoot, commit },
  });
  if (declarations)
    console.log(
      `Public declarations: ${declarations.retained.length} kept, ${declarations.removed} unreachable removed (${declarations.removedBytes} bytes)`,
    );

  console.log("[4/7] Check the runtime modules");
  validateModules(stageRoot, released, integrity);

  console.log("[5/7] Install the dependencies from npm and load every entry");
  const consumerRoot = path.join(releaseRoot, "consumer");
  mkdirSync(consumerRoot);
  await installDependencies(consumerRoot, stageRoot);
  validateLoading(consumerRoot, released);

  console.log("[6/7] Pack the staging tree");
  assertSourceUnchanged();
  const packedRoot = path.join(releaseRoot, "packed");
  mkdirSync(packedRoot);
  // npm 12 reports each packed package under its name.
  const { [manifest.name]: packed } = JSON.parse(
    run(
      npm,
      ["pack", "--json", "--ignore-scripts", "--pack-destination", packedRoot],
      {
        cwd: stageRoot,
        env: { npm_config_cache: path.join(releaseRoot, "npm-cache") },
        capture: true,
      },
    ),
  );
  if (packed?.name !== manifest.name || packed.version !== version)
    fail("npm pack reported another package or version");
  if (packed.filename !== tarballName(manifest.name, version))
    fail(`npm pack wrote ${packed.filename}`);
  validatePackList(packed, stageRoot, released, declarations);

  console.log("[7/7] Check the packed bytes");
  const tarball = path.join(packedRoot, packed.filename);
  const extracted = path.join(releaseRoot, "extracted");
  mkdirSync(extracted);
  run("tar", ["-xzf", tarball, "-C", extracted]);
  if (declarations) {
    validatePackageDeclarations({
      packageRoot: path.join(extracted, "package"),
      packageName: manifest.name,
      dependencyRoots: installedDependencies(consumerRoot),
      consumer: consumers[name],
      projectRoot,
      consumerRoot: path.join(releaseRoot, "type-consumer"),
    });
    console.log(
      "Strict ES2022 and DOM consumer types pass, with and without ambient Emscripten types",
    );
  }
  if (isCrypto) {
    for (const file of ["libcrypto.wasm", "libcrypto.provenance.json"])
      if (
        !readFileSync(path.join(extracted, "package", "lib", file)).equals(
          readFileSync(path.join(source, "src", file)),
        )
      )
        fail(`lib/${file} changed while packing`);
    const readme = readFileSync(
      path.join(extracted, "package", "README.md"),
      "utf8",
    );
    if (
      !readme.includes(
        `${cdnDirectory(manifest.name, version)}libcrypto.wasm`,
      ) ||
      !readme.includes(integrity)
    )
      fail("the packed README does not name this release's WASM");
  }

  const finalName = DRY_RUN
    ? dryRunTarballName(manifest.name, version)
    : packed.filename;
  const finalTarball = path.join(projectRoot, finalName);
  copyFileSync(tarball, finalTarball);
  const packedBytes = readFileSync(finalTarball);
  const digest = sha512(packedBytes);
  writeFileSync(`${finalTarball}.sha512`, `${digest}  ${finalName}\n`);

  console.log("");
  if (DRY_RUN)
    console.log(
      `DRY RUN against ${registry}: not a release; nothing may publish or upload it`,
    );
  console.log(`${DRY_RUN ? "Dry-run" : "Release"} package: ${finalTarball}`);
  console.log(`Tarball SHA-512: ${digest} (also in ${finalName}.sha512)`);
  console.log(`npm dist.integrity: ${integrityOfHex(digest)}`);
  // npm pack compresses with Node's zlib: an official Node build (CI's)
  // and a Homebrew one (the system zlib) write different gzip streams of
  // the same tar. Compare a local pack with a release by this digest:
  // gzip -dc <tarball> | sha512sum.
  console.log(
    `Uncompressed tar SHA-512: ${sha512(gunzipSync(packedBytes))} (zlib ${process.versions.zlib})`,
  );
  console.log(
    `Package files: ${packed.entryCount}, ${packed.size} bytes packed, ${packed.unpackedSize} unpacked`,
  );
  console.log(`Tag: ${tag}`);
  console.log(`Release URL: ${releaseUrl(manifest.name, version)}`);
  if (built)
    console.log(`CDN directory: ${cdnDirectory(manifest.name, version)}`);
  if (isCrypto) {
    console.log(`WASM bytes: ${wasm.byteLength}`);
    console.log(`WASM SHA-512: ${sha512(wasm)}`);
    console.log(`WASM SRI: ${integrity}`);
    console.log(`libsodium commit: ${cryptoSourcePins.LIBSODIUM_COMMIT}`);
    console.log(`libsodium tree: ${cryptoSourcePins.LIBSODIUM_TREE}`);
  }
} finally {
  rmSync(releaseRoot, { recursive: true, force: true });
}
