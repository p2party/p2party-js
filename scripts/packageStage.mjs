// One @p2party package as its release tarball lays it out, shared by
// `npm run release:pack -w @p2party/<name>` (scripts/buildRelease.mjs) and
// `npm run check:consumer` (scripts/checkConsumerTypes.mjs), so the consumer
// check reads exactly what a release ships.
//
// The staged package.json differs from the workspace's in three ways:
// - the "p2party-source" condition is gone: it points at src/, which a
//   tarball does not carry;
// - scripts and devDependencies are gone: they build the package, and the
//   tarball is already built;
// - each @p2party dependency is the GitHub release tarball of its exact
//   version, the form npm installs once however many packages name it.
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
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

export const RELEASE_REPOSITORY = "https://github.com/p2party/p2party-js";
export const CDN_ORIGIN = "https://cdn.p2party.com";

/** "crypto" for "@p2party/crypto". */
export const shortName = (name) => name.replace(/^@p2party\//u, "");
/** The git tag of a package's release: crypto-v0.1.0. */
export const releaseTag = (name, version) => `${shortName(name)}-v${version}`;
/** The tarball npm pack writes, and its release asset name. */
export const tarballName = (name, version) =>
  `p2party-${shortName(name)}-${version}.tgz`;
/** The release asset a dependent package names in its dependencies. */
export const releaseUrl = (name, version) =>
  `${RELEASE_REPOSITORY}/releases/download/${releaseTag(name, version)}/${tarballName(name, version)}`;
/** The CDN directory of one package version. */
export const cdnDirectory = (name, version) =>
  `${CDN_ORIGIN}/${shortName(name)}@${version}/`;

export const packageRoot = (name) =>
  path.join(projectRoot, "packages", shortName(name));

export const readManifest = (name) =>
  JSON.parse(
    readFileSync(path.join(packageRoot(name), "package.json"), "utf8"),
  );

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
 * Lay `name` out in `stageRoot` from the built `libDir`: the release
 * package.json, lib/, the README, CHANGELOG, license and notices, and the
 * declarations an export reaches (the rest are removed).
 */
export const stagePackage = ({ name, stageRoot, libDir }) => {
  const root = packageRoot(name);
  const manifest = releaseManifest(readManifest(name));
  mkdirSync(stageRoot, { recursive: true });
  writeFileSync(
    path.join(stageRoot, "package.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );
  cpSync(libDir, path.join(stageRoot, "lib"), {
    recursive: true,
    filter: (source) => !source.endsWith(".map"),
  });
  for (const file of ["README.md", "CHANGELOG.md", "THIRD_PARTY_NOTICES.md"])
    if (existsSync(path.join(root, file)))
      cpSync(path.join(root, file), path.join(stageRoot, file));
  cpSync(
    path.join(projectRoot, "LICENSE.md"),
    path.join(stageRoot, "LICENSE.md"),
  );
  const declarations = preparePackageDeclarations({
    packageRoot: stageRoot,
    sourceRoot: path.join(root, "src"),
  });
  return { manifest, declarations };
};
