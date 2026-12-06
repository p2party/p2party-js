// One @p2party package as its release tarball lays it out, shared by
// `npm run release:pack -w @p2party/<name>` (scripts/buildRelease.mjs) and
// `npm run check:consumer` (scripts/checkConsumerTypes.mjs), so the consumer
// check reads exactly what a release ships.
//
// A package with a `dist` script ships its build (lib/); one without, such as
// @p2party/wallet, ships the files its package.json lists, as they are.
// Every file staged from the package's folder is one git tracks: an
// untracked file, even one .gitignore hides (a src/.env.local), never ships.
//
// The staged package.json differs from the workspace's in three ways:
// - the "p2party-source" condition is gone: it points at src/, which a
//   tarball does not carry;
// - scripts and devDependencies are gone: they build the package, and the
//   tarball is already built;
// - each @p2party dependency is the GitHub release tarball of its exact
//   version, the form npm installs once however many packages name it.
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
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
import { releaseUrl, shortName } from "./releaseNames.mjs";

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
 * with "/" separators. A tracked symlink or submodule is refused: a tarball
 * holds files.
 */
export const trackedFiles = (relative) =>
  execFileSync("git", ["ls-files", "-s", "-z", "--", relative], {
    cwd: projectRoot,
    encoding: "utf8",
  })
    .split("\0")
    .filter(Boolean)
    .map((line) => {
      const [mode] = line.split(" ", 1);
      const file = line.slice(line.indexOf("\t") + 1);
      if (mode !== "100644" && mode !== "100755")
        throw new Error(`${file} is not a regular file in git (mode ${mode})`);
      return file;
    });

/** Copy each tracked file under `relative` to the same path under `stageRoot`
 * less `base`. */
const stageTracked = (relative, base, stageRoot) => {
  for (const file of trackedFiles(relative)) {
    const target = path.join(stageRoot, path.relative(base, file));
    mkdirSync(path.dirname(target), { recursive: true });
    cpSync(path.join(projectRoot, file), target);
  }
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
  released.exports = withoutSourceCondition(manifest.exports);
  if (manifest.dependencies)
    released.dependencies = Object.fromEntries(
      Object.entries(manifest.dependencies).map(([dependency, version]) => {
        if (!dependency.startsWith("@p2party/")) return [dependency, version];
        if (!PACKAGES.includes(shortName(dependency)))
          return [dependency, version];
        if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u.test(version))
          throw new Error(
            `${manifest.name} names ${dependency} ${version}; a workspace dependency is an exact version`,
          );
        return [dependency, releaseUrl(dependency, version)];
      }),
    );
  return released;
};

/**
 * Lay `name` out in `stageRoot`: the release package.json; the built `libDir`
 * as lib/, or for a package without a build the tracked files its
 * package.json lists; the README, CHANGELOG, license and notices; and the
 * declarations an export reaches (the rest are removed).
 */
export const stagePackage = ({ name, stageRoot, libDir }) => {
  const root = packageRoot(name);
  const folder = path.relative(projectRoot, root).split(path.sep).join("/");
  const workspace = readManifest(name);
  const manifest = releaseManifest(workspace);
  mkdirSync(stageRoot, { recursive: true });
  writeFileSync(
    path.join(stageRoot, "package.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );
  const documents = ["README.md", "CHANGELOG.md", "THIRD_PARTY_NOTICES.md"];
  for (const file of documents)
    stageTracked(`${folder}/${file}`, folder, stageRoot);
  stageTracked("LICENSE.md", "", stageRoot);
  if (!isBuilt(workspace)) {
    for (const file of workspace.files ?? [])
      if (!documents.includes(file))
        stageTracked(`${folder}/${file}`, folder, stageRoot);
    return { manifest, declarations: undefined };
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
  const declarations = preparePackageDeclarations({
    packageRoot: stageRoot,
    sourceRoot: path.join(root, "src"),
  });
  return { manifest, declarations };
};
