// The release tarball of one @p2party package, as the CDN serves it. Shared
// by scripts/uploadToCDN.mjs and scripts/verifyCDN.mjs, so the CDN holds
// exactly the bytes of the GitHub release, under
// cdn.p2party.com/<package>@<version>/.
//
// The tarball is p2party-<package>-<version>.tgz at the repository root, as
// `npm run release:pack` writes it (P2PARTY_RELEASE_TARBALL names another),
// and must match its .sha512 file. A dry run's tarball (named
// p2party-<package>-<version>.dry-run.tgz) is read only with --dry-run, and
// so is one whose manifest names a dependency other than by exact version.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DRY_RUN,
  inexactDependencies,
  shortName,
  tarballName,
} from "./releaseNames.mjs";

const projectRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

/** What the CDN serves, by extension: the runtime files of lib/. */
const CONTENT_TYPES = {
  ".mjs": "application/javascript",
  ".js": "application/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

/** The tarball this run reads: the environment's, or the package's in cwd. */
export const releaseTarballPath = () => {
  const named = process.env.P2PARTY_RELEASE_TARBALL?.trim();
  if (named) return path.resolve(named);
  const { name, version } = JSON.parse(readFileSync("package.json", "utf8"));
  return path.join(projectRoot, tarballName(name, version));
};

/** One file of a tarball, by its path in it (package/package.json). */
export const readTarballFile = (tarball, file) =>
  execFileSync("tar", ["-xOzf", tarball, file], {
    maxBuffer: 64 * 1024 * 1024,
  });

/**
 * The package's manifest and its CDN assets: each runtime file of lib/ with
 * its key, content type and bytes.
 */
export const readReleaseTarball = (tarball = releaseTarballPath()) => {
  if (!existsSync(tarball))
    throw new Error(`${tarball} is missing: run npm run release:pack first`);
  const digest = createHash("sha512")
    .update(readFileSync(tarball))
    .digest("hex");
  const sums = `${tarball}.sha512`;
  if (!existsSync(sums)) throw new Error(`${sums} is missing`);
  const [expected] = readFileSync(sums, "utf8").trim().split(/\s+/u);
  if (expected !== digest)
    throw new Error(`${tarball} does not match ${path.basename(sums)}`);
  const manifest = JSON.parse(
    readTarballFile(tarball, "package/package.json").toString("utf8"),
  );
  if (!DRY_RUN && path.basename(tarball).endsWith(".dry-run.tgz"))
    throw new Error(`${tarball} was packed for a dry run: never uploaded`);
  const inexact = inexactDependencies(manifest);
  if (!DRY_RUN && inexact.length > 0)
    throw new Error(
      `${tarball} names ${inexact.join(", ")}, not by exact version: no release, never uploaded`,
    );
  const directory = `${shortName(manifest.name)}@${manifest.version}`;
  const assets = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" })
    .split("\n")
    .filter(
      (file) =>
        file.startsWith("package/lib/") &&
        Object.hasOwn(CONTENT_TYPES, path.posix.extname(file)),
    )
    .sort()
    .map((file) => {
      const relative = file.slice("package/lib/".length);
      return {
        file: relative,
        key: `${directory}/${relative}`,
        contentType: CONTENT_TYPES[path.posix.extname(file)],
        bytes: readTarballFile(tarball, file),
      };
    });
  if (assets.length === 0)
    throw new Error(
      `${manifest.name} ${manifest.version} has no runtime files in lib/ for the CDN`,
    );
  return { manifest, digest, directory, assets };
};
