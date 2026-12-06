// The names a release uses: its tag, its tarball and that tarball's URL, its
// CDN directory, npm, and what makes a run a dry run. Read by the release tooling
// (packageStage.mjs, buildRelease.mjs) and by the CDN scripts
// (releaseTarball.mjs), which import nothing but Node built-ins and the S3
// client.

export const GITHUB = "https://github.com";

/**
 * `--dry-run`, given to the script: a rehearsal of a release
 * (docs/releasing.md). Its tarball is named as one (dryRunTarballName), and
 * the release jobs and the CDN upload refuse it.
 */
export const DRY_RUN = process.argv.includes("--dry-run");

export const RELEASE_REPOSITORY = `${GITHUB}/p2party/p2party-js`;
export const NPM_REGISTRY = "https://registry.npmjs.org/";

/**
 * The local registry a dry run installs and looks up the @p2party packages
 * from (scripts/releaseMirror.mjs), or undefined. P2PARTY_DRY_RUN_REGISTRY
 * names it; it must be http on this machine (127.0.0.1 or localhost) on a
 * port above 5000, and it is refused without --dry-run, so a real release
 * only ever reads npm and GitHub.
 */
export const dryRunRegistry = () => {
  const value = process.env.P2PARTY_DRY_RUN_REGISTRY?.trim();
  if (!value) return undefined;
  if (!DRY_RUN)
    throw new Error(
      `P2PARTY_DRY_RUN_REGISTRY=${value} is for a dry run only: add --dry-run, or unset it`,
    );
  const url = URL.parse(value);
  if (
    url?.protocol !== "http:" ||
    !["127.0.0.1", "localhost"].includes(url.hostname) ||
    !(Number(url.port) > 5000) ||
    url.pathname !== "/"
  )
    throw new Error(
      `P2PARTY_DRY_RUN_REGISTRY=${value} is not http://127.0.0.1:<port above 5000>/`,
    );
  return url.href;
};
dryRunRegistry();

/** npm's dist.integrity of a tarball whose SHA-512 is `hex`, as its .sha512
 * file gives it. */
export const integrityOfHex = (hex) =>
  `sha512-${Uint8Array.fromHex(hex).toBase64()}`;
export const CDN_ORIGIN = "https://cdn.p2party.com";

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
 * other than a GitHub release of the p2party organization. The @p2party
 * packages of this repository are named by exact version; a URL names a
 * release of another p2party repository only until it is on npm.
 */
export const unreleasedUrls = (manifest) =>
  Object.values(manifest.dependencies ?? {}).filter(
    (wanted) =>
      /^[a-z][a-z0-9+.-]*:/iu.test(wanted) &&
      !wanted.startsWith(`${GITHUB}/p2party/`),
  );
/** A package's GitHub release asset: its tarball (and, with .sha512 added,
 * the tarball's SHA-512). */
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
