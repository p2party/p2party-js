// The names a release uses: its tag, its tarball and that tarball's URL, its
// CDN directory, and what makes a run a dry run. Read by the release tooling
// (packageStage.mjs, buildRelease.mjs) and by the CDN scripts
// (releaseTarball.mjs), which import nothing but Node built-ins and the S3
// client.

export const GITHUB = "https://github.com";

/**
 * `--dry-run`, given to the script: a rehearsal of a release
 * (docs/releasing.md). Its tarball is named as one (dryRunTarballName), and
 * the publish job and the CDN upload refuse it.
 */
export const DRY_RUN = process.argv.includes("--dry-run");

/**
 * Where the releases are. P2PARTY_RELEASE_ORIGIN replaces https://github.com
 * for a dry run against releases served locally, and only for a dry run: the
 * tarballs packed with it name those local URLs in their manifest. Without
 * --dry-run any other origin stops every script that reads this module.
 */
const origin = process.env.P2PARTY_RELEASE_ORIGIN?.trim() || GITHUB;
if (origin !== GITHUB && !DRY_RUN)
  throw new Error(
    `P2PARTY_RELEASE_ORIGIN=${origin} is for a dry run only: add --dry-run, or unset it`,
  );
export const RELEASE_ORIGIN = origin;
export const RELEASE_REPOSITORY = `${RELEASE_ORIGIN}/p2party/p2party-js`;
export const CDN_ORIGIN = "https://cdn.p2party.com";

/**
 * The .npmrc of an application that installs @p2party packages
 * (docs/releasing.md): URLs only when its own package.json lists them, and
 * no @p2party name from a registry, where anyone may publish one.
 */
export const APPLICATION_NPMRC =
  "allow-remote=root\n@p2party:registry=https://p2party-has-no-registry.invalid/\n";

/** "crypto" for "@p2party/crypto". */
export const shortName = (name) => name.replace(/^@p2party\//u, "");
/** The git tag of a package's release: crypto-v0.1.0. */
export const releaseTag = (name, version) => `${shortName(name)}-v${version}`;
/** The tarball npm pack writes, and its release asset name. */
export const tarballName = (name, version) =>
  `p2party-${shortName(name)}-${version}.tgz`;
/** What a dry run writes in place of tarballName: never a release asset. */
export const dryRunTarballName = (name, version) =>
  `p2party-${shortName(name)}-${version}.dry-run.tgz`;
/**
 * The dependencies of a packed manifest that a release cannot name: a URL
 * other than a GitHub release of the p2party organization. A dry run's
 * manifest names its local mirror; a release's names none of these.
 */
export const unreleasedUrls = (manifest) =>
  Object.values(manifest.dependencies ?? {}).filter(
    (wanted) =>
      /^[a-z][a-z0-9+.-]*:/iu.test(wanted) &&
      !wanted.startsWith(`${GITHUB}/p2party/`),
  );
/** The release asset a dependent package names in its dependencies. */
export const releaseUrl = (name, version) =>
  `${RELEASE_REPOSITORY}/releases/download/${releaseTag(name, version)}/${tarballName(name, version)}`;
/**
 * The release an @p2party URL names, in the form every p2party repository
 * releases with: https://github.com/p2party/<repository>/releases/download/
 * <package>-v<version>/p2party-<package>-<version>.tgz. Undefined for any
 * other URL.
 */
export const readReleaseUrl = (url) => {
  const match =
    /^https:\/\/github\.com\/p2party\/([a-z0-9-]+)\/releases\/download\/([a-z0-9-]+)-v([0-9A-Za-z.+-]+)\/p2party-\2-\3\.tgz$/u.exec(
      url,
    );
  return match
    ? { repository: match[1], name: `@p2party/${match[2]}`, version: match[3] }
    : undefined;
};
/** The CDN directory of one package version. */
export const cdnDirectory = (name, version) =>
  `${CDN_ORIGIN}/${shortName(name)}@${version}/`;
