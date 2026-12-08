# Releasing the packages

Each package of `packages/` is released on its own, with its own version. One release is one tarball, in three places: the package's GitHub release (with the tarball's SHA-512), npm, and, for the packages with a build, the CDN.

| Package           | Tag                 | GitHub release assets                             | npm                         | CDN directory                               |
| ----------------- | ------------------- | ------------------------------------------------- | --------------------------- | ------------------------------------------- |
| `@p2party/<name>` | `<name>-v<version>` | `p2party-<name>-<version>.tgz` and `….tgz.sha512` | `@p2party/<name>@<version>` | `https://cdn.p2party.com/<name>@<version>/` |

For example, `@p2party/crypto` 0.1.4 is tagged `crypto-v0.1.4`, and its tarball is `https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.4/p2party-crypto-0.1.4.tgz`. The `.sha512` file holds one line in `sha512sum`'s format: the hex digest, two spaces, the file name. npm's `dist.integrity` of the same version is that digest in base64, after `sha512-`: npm and GitHub hold the same bytes.

A version is three numbers, `x.y.z`. The tagged workflow refuses any other (`scripts/verifyReleaseTag.mjs`), so no package has a prerelease, and npm serves each version under `latest`.

The umbrella package `p2party` stops at 0.24.1. Its tags (`v0.14.10` to `v0.24.1`) and GitHub releases stay as they are; nothing is released under that name again.

## Release order

A package names each `@p2party` package it uses by its exact version on npm (`"@p2party/crypto": "0.1.4"`), in the repository and in its tarball alike, so the packages are released from the bottom up, in the order of the root `package.json` workspaces:

1. `@p2party/crypto`
2. `@p2party/protocol`
3. `@p2party/session` (uses crypto and protocol)
4. `@p2party/net` (uses crypto and protocol)
5. `@p2party/rendezvous` (uses crypto, protocol, session and net)
6. `@p2party/rooms` (uses crypto, protocol, session and net)
7. `@p2party/transfers` (research candidate using crypto, protocol, net and rooms)
8. `@p2party/wallet` (uses `@p2party/ledger-client`, released from p2party-server)

Only the packages that changed get a new version. When a package changes, every package that uses it moves to the new version and is released after it. In the repository npm links the workspaces.

`npm run release:pack` refuses a package when a package it uses is not released at the version it names: no tag here, a folder changed since that tag, not on npm at that version, on npm with other bytes than its GitHub release (npm's `dist.integrity` against the release's `.sha512`), or listed on npm with its tarball not served yet. The package would ship against bytes nobody tested. It refuses a range or a URL for any dependency.

A package of another p2party repository is checked against that repository's GitHub release, named in `RELEASED_ELSEWHERE` in `scripts/releaseNames.mjs`: the wallet's `@p2party/ledger-client` 0.7.2-testnet.2 against the release `ledger-client-v0.7.2-testnet.2` of p2party-server.

## The repository's settings

These are applied on GitHub and npm, and the workflows are written for them:

- Actions run only these six actions, each pinned to a commit: `actions/checkout`, `actions/setup-node`, `oven-sh/setup-bun`, `actions/upload-artifact`, `actions/download-artifact` and `mymindstorm/setup-emsdk`. A workflow token reads only, unless a job asks for more.
- Only the owner may create, move or delete tags matching `v*` and `*-v*`. The workflows never make a tag.
- GitHub releases are immutable: once published, a release's files never change.
- The environments `npm` and `cdn` accept only runs for tags matching `*-v*`. The `cdn` environment holds the upload's secrets: `AWS_S3_REGION`, `AWS_S3_BUCKET`, `AWS_S3_ACCESS_KEY` and `AWS_S3_SECRET_KEY`.
- Pushing `master` runs `ci.yml`.

## Make a release

Needs Node 26, npm 12.2.3, Bun 1.4.5 and, for `@p2party/crypto`, Emscripten 7.0.1 with the libsodium submodule checked out.

1. Move the package's version in its `package.json`, and in the `package.json` of every package that uses it. Add a `## [<version>]` section at the top of its `CHANGELOG.md`, in plain language.
2. Run `npm run docs:api` to refresh each package’s public reference, then `npm run check`, and, to see the release's checks pass before tagging, `npm run release:pack -w @p2party/<name>` (below). Commit, and push `master`.
3. The owner tags the commit `<name>-v<version>` and pushes the tag. The commit must be on `master`: the workflow refuses a tag anywhere else before it installs anything.
4. The tag runs `.github/workflows/release.yml`: it builds and checks the package, creates the GitHub release, stages the tarball on npm, and uploads its files to the CDN.
5. The owner approves the staged version on npmjs.com, with two-factor authentication. npm then serves it under `latest`.

   npm does not list a staged version until it is approved: `npm view` answers E404 for it. So running the npm job again before the approval tries to stage the version again, and npm refuses with E409. The job then fails, naming both causes of an E409 (a new package still being processed, below, or a version waiting for approval). Approve or reject the staged version first, then run the job again: it finds npm holding the release's bytes and passes.

6. Check that npm holds the GitHub release's bytes: `npm view @p2party/<name>@<version> dist.integrity` is `sha512-` and the base64 of the hex digest in the release's `.sha512`.

npm lists a new version some seconds before it serves its tarball, and a new package's first tarball can answer 404 for several minutes more. A check that installs, and the release of a package that uses this one, wait until the tarball is served, not only until `npm view` shows the version: `release:pack` checks it and stops, saying so, when npm lists a dependency it does not serve yet.

`npm run release:pack -w @p2party/<name>` builds the package from its commit, archived into a fresh tree, stages it in another and checks it there:

- that it ships committed bytes: nothing in the package's folder, `scripts/`, the root `package.json`, `package-lock.json`, `tsconfig.json`, `.npmrc` or `LICENSE.md` is modified, staged or untracked when it starts. It then builds and stages from `git archive` of the commit HEAD named when it started: the packages it builds and builds against, their build configurations and `scripts/rollupPackage.mjs`, and the files it stages, which are the ones the commit holds, so a file `.gitignore` hides (a `src/.env.local`) never ships. An edit made to them while it runs, or a package file git is told not to look at (`git update-index --skip-worktree`), cannot reach the tarball. The release tooling itself runs from the checkout: `scripts/buildRelease.mjs` and the modules it imports, `packages/crypto/scripts/cryptoSourcePins.cjs`, the `package.json` files it reads, and `node_modules`. git reports no edit to a file marked skip-worktree or assume-unchanged, so such a mark on a file of `scripts/`, `packages/*/scripts/` or a `package.json` stops it before it builds anything, and a `package.json` that is not the commit's stops it too. A package that uses `@p2party/crypto` builds it, for the declarations it builds against, with the WASM of the crypto release it names, read from that release's tarball on npm and checked against its integrity: the WASM is a build output, not committed. Before packing, it checks that the build rewrote no file of the commit;
- the release order above, and that the documentation names no other released version of this package (the CHANGELOG headings are the released versions);
- for `@p2party/crypto`: Node 26, Emscripten 7.0.1 and every source pin; it compiles the production WASM, writes its SRI into `src/wasmLoader.ts` and into the crypto README with the CDN URL, and checks the provenance and the generated glue;
- that the runtime modules import only their own files, Node built-ins and the packages they declare, and that only `@p2party/crypto` holds the WASM pin;
- that an application installs the dependencies from npm, each as the tarball checked against its GitHub release, and that every entry loads by name with the network shut; `@p2party/session` also makes an identity offline and runs `examples/standalone-e2ee.ts`;
- that the tarball holds exactly the staged files (the package's `files` and nothing else), that it holds no declaration TypeScript reads as CommonJS (a `.d.cts`, or a `.d.ts` of a package without `"type": "module"`), and that its declarations type-check strictly, with `skipLibCheck` off, in an application without the checkout's types, under each module setting an application may use: `bundler`, `preserve`, `node16`, `node18` (with `node16` and `nodenext` resolution), `node20` and `nodenext`.

It writes `p2party-<name>-<version>.tgz` and its `.sha512` to the repository root, and prints the tarball's SHA-512, its npm `dist.integrity` and the SHA-512 of the tar inside. When the compiled WASM differs from the committed one, `@p2party/crypto`'s run rewrites `packages/crypto/src/wasmLoader.ts`, `packages/crypto/README.md` and the generated glue in its archive, copies each file it rewrote to the working tree, and stops before packing: commit them and run it again.

### The same bytes from a local build

The tar inside a tarball is the same from any machine with the pinned toolchain. The gzip stream around it is not: `npm pack` compresses with Node's zlib, and the official Node builds (CI's, from `actions/setup-node`) bundle a zlib that writes another stream than the system zlib Homebrew's Node links. So compare a local build with a release by its tar:

```sh
gzip -dc p2party-<name>-<version>.tgz | sha512sum
```

Every job that packs, in `release.yml` and `ci.yml`, uses the same official build, Node 26.14.0. The GitHub release, npm and the CDN all carry CI's tarball, never a local one.

## The first version of a package

npm has no package of that name yet, so it has no trusted publisher to stage it with. The first version goes out in this order, as the first one did (`@p2party/ledger-client` 0.7.2-testnet.2):

1. The owner pushes the tag `<name>-v<version>`.
2. The build and the GitHub release succeed, and so does the CDN upload, which does not wait for npm. The npm job fails, as expected: it finds no package on npm and tries to stage the version, and npm answers E401, since no trusted publisher exists yet. The job says so.
3. The owner downloads the release and publishes that tarball by hand, in a terminal:

   ```sh
   gh release download <name>-v<version> --repo p2party/p2party-js
   sha512sum --check --strict p2party-<name>-<version>.tgz.sha512
   npm publish ./p2party-<name>-<version>.tgz --access public --tag latest
   ```

   npm's two-factor approval in the browser waits only when npm runs in a terminal; run another way, npm exits with EOTP and does not show the link.

4. The owner connects the trusted publisher, which works right after the publish and must be done within two days, and on npmjs.com sets the package to "Require two-factor authentication and disallow tokens":

   ```sh
   npm trust github @p2party/<name> --repo p2party/p2party-js --file release.yml --env npm --allow-stage-publish
   ```

5. The owner runs the failed npm job again, while the workflow run's artifact is kept (seven days). It finds npm holding the same bytes as the GitHub release and passes.

npm answers a new package's first publish with `202 Accepted`, "Your package is being processed and may take a few minutes to become available". Until it is done:

- npm lists a placeholder version, `0.0.0-stage` ("Temporary package placeholder for staged publishing"), under `latest`;
- staging the real version fails with E409, "Cannot stage previously published version": run the npm job again in a few minutes;
- the package lists the real version after about half a minute, but its tarball answers 404 for several minutes more.

The placeholder `0.0.0-stage` stays listed after the real version takes `latest`. It is npm's, not a release, and nothing here treats it as an error.

The npm job publishes by trusted publishing alone (`--allow-stage-publish`, environment `npm`): GitHub's OpenID Connect token proves the workflow to npm, which needs no token of ours, and npm signs the version's provenance and records it in Sigstore's public log.

## The tagged workflow

`.github/workflows/release.yml` runs four jobs, so that no token that can write, no npm identity and no secret is ever in a job where a dependency's code has run:

Every job that needs npm, here and in `ci.yml`, installs npm 12.2.3 from the registry's tarball, which it checks against the SHA-512 the registry gives for it (`dist.integrity` of `npm@12.2.3`, written into the step) before any of it runs, and installs offline with `--ignore-scripts`.

- **build**, read-only: refuses a tag whose commit is not on `master`, installs the dependencies, compiles the WASM and checks that the generated crypto files, loader pin and README are unchanged, runs `npm run check`, and only then runs `release:pack`; the step that packs records the tarball's SHA-512 as a job output before anything else runs, and the job hands on only the tarball and its `.sha512`. No check runs after packing: a check runs dependency code (the test runner, linters, bundlers), which could otherwise replace the tarball and its `.sha512` together;
- **publish**, the only job that can write to the repository: no checkout, no install and no build. It checks the tarball against the digest the build recorded and against its `.sha512`, and the tag against the package's name and version, then creates the release with `gh release create --verify-tag`. A release that already holds exactly these two files passes untouched; one that holds anything else fails the job, since a release never changes;
- **npm**, in the `npm` environment, the only job that can prove the workflow's identity to npm (`id-token: write`): no checkout and no install, only Node and npm 12.2.3. It checks the tarball the same way, then asks npm for the version. npm holding this tarball (`dist.integrity` equal to the build's digest) passes; npm holding other bytes fails loudly; npm without the version gets the tarball staged with `npm stage publish`, for the owner's approval. It takes a version for a package's first only when npm answers that it has no package of that name (E404); any other failure to ask npm fails the job, and nothing is staged. A first version cannot be staged (E401: no trusted publisher yet). npm refuses to stage a version it already holds but does not list (E409): a new package's first publish that npm is still processing, or a version already staged and waiting for approval. The job fails with a message that says which applies, and what to do;
- **cdn**, in the `cdn` environment: restores no cache (`package-manager-cache: false`), installs the locked dependencies with `--ignore-scripts`, so none of their code runs before the upload, checks the tarball against the recorded digest and its `.sha512` again, and uploads every runtime file of its `lib/`, gzipped, under `<name>@<version>/`, immutable; only the upload step is given the CDN credentials, and it refuses to replace an object whose content differs. It then fetches each file back and compares the bytes. The uploader uses `@aws-sdk/client-s3`, the one dependency whose code runs there. It does not wait for the npm job.

`tests/scripts/releaseWorkflow.test.ts` reads both workflows and holds these properties; it runs the jobs' scripts against a swapped tarball, and against stand-ins for `gh` and `npm`: a release made once and never repaired, npm holding the same bytes, other bytes, no version, no package, or no answer.

## A dry run

Test the tooling in a scratch clone, never in the working tree: `release:pack` rewrites the crypto README and loader when the WASM changes. A dry run reads the packages it uses from a registry on this machine, which also serves their GitHub release downloads:

```sh
node scripts/releaseMirror.mjs /path/to/mirror 55870 &
P2PARTY_DRY_RUN_REGISTRY=http://127.0.0.1:55870/ npm run release:pack -w @p2party/<name> -- --dry-run
```

The registry must be on this machine, on a port above 5000, and `P2PARTY_DRY_RUN_REGISTRY` is refused without `--dry-run`, by every script that reads it. A dry run writes `p2party-<name>-<version>.dry-run.tgz` and its `.sha512`; copy them into the mirror folder under the release names (`<name>-v<version>/p2party-<name>-<version>.tgz` and its `.sha512`) for the packages after it, and tag each package in the clone as you go. Nothing releases a dry run's tarball: the release jobs take only `p2party-<name>-<version>.tgz`, and `uploadcdn` and `verify:cdn` refuse it unless given `--dry-run` themselves. `P2PARTY_CDN_BASE_URL` points `verify:cdn` at another CDN, and `P2PARTY_RELEASE_TARBALL` names the tarball `uploadcdn` and `verify:cdn` read. A package that uses no other `@p2party` package, such as `@p2party/crypto`, needs no registry for its dry run.
