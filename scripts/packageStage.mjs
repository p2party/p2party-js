// One @p2party package as its release tarball lays it out, shared by
// `npm run release:pack -w @p2party/<name>` (scripts/buildRelease.mjs) and
// `npm run check:consumer` (scripts/checkConsumerTypes.mjs), so the consumer
// check reads exactly what a release ships.
//
// A package with a `dist` script ships its build (lib/); one without, such as
// @p2party/wallet, ships the files its package.json lists, as they are, and
// the declarations its tsconfig.types.json emits from their JSDoc (types/).
// Every file staged from the package's folder is one git tracks: an
// untracked file, even one .gitignore hides (a src/.env.local), never ships.
// A release stages from its commit, archived (`source`): the files the
// commit holds, with its bytes, whatever the working tree holds.
//
// The staged package.json differs from the workspace's in two ways:
// - the "p2party-source" condition is gone: it points at src/, which a
//   tarball does not carry;
// - scripts and devDependencies are gone: they build the package, and the
//   tarball is already built.
// Each @p2party package of this repository is named, here and in the
// tarball, by its exact version on npm.
import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { preparePackageDeclarations } from "./packageDeclarations.mjs";

export const projectRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

/** The workspaces, each after the packages it uses: the release order. */
export const PACKAGES = JSON.parse(
  readFileSync(path.join(projectRoot, "package.json"), "utf8"),
).workspaces.map((workspace) => path.basename(workspace));

// The names of releases, tags, tarballs and CDN directories, and the dry-run
// rules, live in releaseNames.mjs, which the CDN scripts read without the
// build tooling.
export * from "./releaseNames.mjs";
import { inexactDependencies, shortName } from "./releaseNames.mjs";

/** A package with a `dist` script ships lib/; another ships its sources. */
export const isBuilt = (manifest) => typeof manifest.scripts?.dist === "string";

export const packageRoot = (name) =>
  path.join(projectRoot, "packages", shortName(name));

export const readManifest = (name) =>
  JSON.parse(
    readFileSync(path.join(packageRoot(name), "package.json"), "utf8"),
  );

/**
 * The files git tracks under `relative` (a path from the repository root),
 * with "/" separators: in `commit` when given, otherwise in git's index. A
 * tracked symlink or submodule is refused: a tarball holds files.
 */
export const trackedFiles = (relative, commit) =>
  execFileSync(
    "git",
    commit
      ? ["ls-tree", "-r", "-z", commit, "--", relative]
      : ["ls-files", "-s", "-z", "--", relative],
    { cwd: projectRoot, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  )
    .split("\0")
    .filter(Boolean)
    .map((line) => {
      const [mode] = line.split(" ", 1);
      const file = line.slice(line.indexOf("\t") + 1);
      if (mode !== "100644" && mode !== "100755")
        throw new Error(`${file} is not a regular file in git (mode ${mode})`);
      return file;
    });

/** The checkout, whose tracked files a stage copies unless told otherwise. */
const CHECKOUT = { root: projectRoot, commit: undefined };

/** Copy each tracked file under `relative` from `source` to the same path
 * under `stageRoot` less `base`. */
const stageTracked = (relative, base, stageRoot, source) => {
  for (const file of trackedFiles(relative, source.commit)) {
    const target = path.join(stageRoot, path.relative(base, file));
    mkdirSync(path.dirname(target), { recursive: true });
    cpSync(path.join(source.root, file), target);
  }
};

/**
 * The declarations of a package without a build, emitted from its sources'
 * JSDoc by its tsconfig.types.json into `stageRoot`/types/; none when it
 * has no such file. Every `types` its exports name must be among them.
 */
const emitDeclarations = (root, stageRoot, manifest) => {
  const config = path.join(root, "tsconfig.types.json");
  if (!existsSync(config)) return undefined;
  const outDir = path.join(stageRoot, "types");
  try {
    execFileSync(
      process.execPath,
      [
        path.join(projectRoot, "node_modules", "typescript", "bin", "tsc"),
        "-p",
        config,
        "--outDir",
        outDir,
      ],
      { cwd: root, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" },
    );
  } catch (error) {
    throw new Error(
      `${manifest.name}'s declarations did not emit\n${error.stdout ?? ""}${error.stderr ?? ""}`,
      { cause: error },
    );
  }
  const retained = readdirSync(outDir, { recursive: true })
    .map((file) => `types/${String(file).split(path.sep).join("/")}`)
    .filter((file) => /\.d\.[cm]?ts$/u.test(file))
    .sort();
  const named = [manifest.types, ...Object.values(manifest.exports ?? {})]
    .map((target) => (typeof target === "object" ? target?.types : target))
    .filter((target) => typeof target === "string" && target.includes(".d."));
  for (const target of named)
    if (!retained.includes(target.slice(2)))
      throw new Error(
        `${manifest.name} names ${target}, which was not emitted`,
      );
  return { retained, removed: 0, removedBytes: 0 };
};

const withoutSourceCondition = (value) => {
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([condition]) => condition !== "p2party-source")
      .map(([key, nested]) => [key, withoutSourceCondition(nested)]),
  );
};

/** The package.json a release of `manifest` ships. */
export const releaseManifest = (manifest) => {
  const released = { ...manifest };
  delete released.scripts;
  delete released.devDependencies;
  // The ESM bundle already contains these libraries. The clean consumer check
  // verifies that its public modules and declarations work without installing them.
  if (manifest.p2party?.bundledLibraries) {
    released.dependencies = { ...manifest.dependencies };
    for (const name of manifest.p2party.bundledLibraries) {
      if (
        !isBuilt(manifest) ||
        name.startsWith("@p2party/") ||
        !Object.hasOwn(released.dependencies, name)
      )
        throw new Error(`${manifest.name} cannot bundle ${name}`);
      delete released.dependencies[name];
    }
  }
  released.exports = withoutSourceCondition(manifest.exports);
  const inexact = inexactDependencies(manifest);
  if (inexact.length > 0)
    throw new Error(
      `${manifest.name} names ${inexact.join(", ")}; a release names each dependency by its exact version`,
    );
  return released;
};

/**
 * Lay `name` out in `stageRoot`: the release package.json; the built `libDir`
 * as lib/, or for a package without a build the tracked files its
 * package.json lists; the README, CHANGELOG, license and notices; and the
 * declarations an export reaches (the rest are removed). The files come
 * from `source`: `commit` archived at `root` (a release), or by default the
 * checkout's tracked files.
 */
export const stagePackage = ({
  name,
  stageRoot,
  libDir,
  source = CHECKOUT,
}) => {
  const folder = `packages/${shortName(name)}`;
  const root = path.join(source.root, folder);
  const workspace = JSON.parse(
    readFileSync(path.join(root, "package.json"), "utf8"),
  );
  const manifest = releaseManifest(workspace);
  mkdirSync(stageRoot, { recursive: true });
  writeFileSync(
    path.join(stageRoot, "package.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );
  const documents = [
    "README.md",
    "API.md",
    "CHANGELOG.md",
    "THIRD_PARTY_NOTICES.md",
  ];
  for (const file of documents)
    stageTracked(`${folder}/${file}`, folder, stageRoot, source);
  stageTracked("LICENSE.md", "", stageRoot, source);
  if (!isBuilt(workspace)) {
    for (const file of workspace.files ?? [])
      if (!documents.includes(file))
        stageTracked(`${folder}/${file}`, folder, stageRoot, source);
    return {
      manifest,
      declarations: emitDeclarations(root, stageRoot, manifest),
    };
  }
  // Only what package.json lists: a worker the entries inline, and the
  // source maps, stay out.
  const shipped = (workspace.files ?? []).filter((pattern) =>
    pattern.startsWith("lib/"),
  );
  cpSync(libDir, path.join(stageRoot, "lib"), {
    recursive: true,
    filter: (source) => {
      if (statSync(source).isDirectory()) return true;
      const file = path
        .join("lib", path.relative(libDir, source))
        .split(path.sep)
        .join("/");
      return shipped.some((pattern) => path.matchesGlob(file, pattern));
    },
  });
  const declarations = preparePackageDeclarations({ packageRoot: stageRoot });
  return { manifest, declarations };
};
