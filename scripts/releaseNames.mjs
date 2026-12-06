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
/**
 * The repository whose GitHub releases carry each @p2party package that a
 * package here uses and this repository does not hold. Its tags and assets
 * are named as this repository's are.
 */
export const RELEASED_ELSEWHERE = {
  "ledger-client": `${GITHUB}/p2party/p2party-server`,
};
export const NPM_REGISTRY = "https://registry.npmjs.org/";

/** An exact version: 0.1.0 or 0.7.2-testnet.2, never a range or a URL. */
export const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u;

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
 * The dependencies, peer and optional dependencies of a manifest that a
 * release cannot name, as "name wanted": a release names each package it
 * uses, or may use beside it, by its exact version on npm, never a range or
 * a URL.
 */
export const inexactDependencies = (manifest) =>
  [
    manifest.dependencies,
    manifest.peerDependencies,
    manifest.optionalDependencies,
  ]
    .flatMap((field) => Object.entries(field ?? {}))
    .filter(([, wanted]) => !EXACT_VERSION.test(wanted))
    .map(([dependency, wanted]) => `${dependency} ${wanted}`);
/** A package's GitHub release asset, in this repository or the one
 * RELEASED_ELSEWHERE names: its tarball (and, with .sha512 added, the
 * tarball's SHA-512). */
export const releaseUrl = (name, version) =>
  `${RELEASED_ELSEWHERE[shortName(name)] ?? RELEASE_REPOSITORY}/releases/download/${releaseTag(name, version)}/${tarballName(name, version)}`;
/** The CDN directory of one package version. */
export const cdnDirectory = (name, version) =>
  `${CDN_ORIGIN}/${shortName(name)}@${version}/`;
