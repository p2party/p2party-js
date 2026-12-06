# Releasing the packages

Each package of `packages/` is released on its own, with its own version: a git tag, a GitHub release carrying its tarball and the tarball's SHA-512, and, for the packages with a build, its files on the CDN. Nothing is published to npm.

| Package           | Tag                 | Release assets                                    | CDN directory                               |
| ----------------- | ------------------- | ------------------------------------------------- | ------------------------------------------- |
| `@p2party/<name>` | `<name>-v<version>` | `p2party-<name>-<version>.tgz` and `….tgz.sha512` | `https://cdn.p2party.com/<name>@<version>/` |

For example, `@p2party/crypto` 0.1.0 is tagged `crypto-v0.1.0`. The release URL of a tarball is `https://github.com/p2party/p2party-js/releases/download/<name>-v<version>/p2party-<name>-<version>.tgz`. The `.sha512` file holds one line in `sha512sum`'s format: the hex digest, two spaces, the file name.

The umbrella package `p2party` stops at 0.24.1. Its tags (`v0.14.10` to `v0.24.1`) and GitHub releases stay as they are; nothing is released under that name again.

## Release order

A package names each `@p2party` package it uses by the URL of that package's release, at an exact version, so the packages are released from the bottom up, in the order of the root `package.json` workspaces:

1. `@p2party/crypto`
2. `@p2party/protocol`
3. `@p2party/session` (uses crypto and protocol)
4. `@p2party/net` (uses crypto and protocol)
5. `@p2party/rendezvous` (uses crypto, protocol, session and net)
6. `@p2party/rooms` (uses crypto, protocol, session and net)
7. `@p2party/wallet` (uses `@p2party/ledger-client`, released from p2party-server)

Only the packages that changed get a new version. When a package changes, every package that uses it moves to the new version and is released after it. In the repository the workspaces name each other by exact version (`"@p2party/crypto": "0.1.0"`), and npm links them; the release rewrites those versions into release URLs.

`npm run release:pack` refuses a package whose dependencies are not released at the version it names (no tag here), or whose dependency's folder changed since that tag: the package would ship against bytes nobody tested.

## Install rule for applications

npm 12 installs a URL only when `allow-remote` allows it. Every application, and this repository, sets in its `.npmrc`:

```ini
allow-remote=root
@p2party:registry=https://p2party-has-no-registry.invalid/
```

No `@p2party` package is on the npm registry, and the second line keeps npm from looking for one there. When a name is not satisfied by a release URL or, in this repository, by a workspace (a workspace that names another at a version that workspace is not), npm would otherwise fetch `@p2party/<name>` from `registry.npmjs.org`, where anyone may have published that name. With the line, the address never resolves (`.invalid` is reserved, RFC 6761) and the install fails: `npm install --offline` reports `ENOTCACHED` for `https://p2party-has-no-registry.invalid/@p2party%2f<name>`, online `ENOTFOUND` (`tests/scripts/npmrc.test.ts`).

With `root`, npm installs a URL only when the project's own `package.json` lists it. A URL that arrives through another package (the site's `@p2party/rooms` names `@p2party/session`) is installed only if the application lists the same URL itself; otherwise npm stops with `EALLOWREMOTE`. So an application lists every `@p2party` package it receives, by the exact URL each package names. npm then installs one copy of each and records the URL and its SHA-512 in the lock file. Each package README lists the URLs it needs.

## Make a release

Needs Node 26, npm 12.2.3, Bun 1.4.5 and, for `@p2party/crypto`, Emscripten 7.0.1 with the libsodium submodule checked out.

1. Move the package's version in its `package.json`, and in the `package.json` of every package that uses it. Add a `## [<version>]` section at the top of its `CHANGELOG.md`, in plain language.
2. Run `npm run check`.
3. Pack it:

   ```sh
   npm run release:pack -w @p2party/<name>
   ```

   It builds the package into a fresh staging tree and checks it there:
   - that it ships committed bytes: nothing in the package's folder, `scripts/`, the root `package.json`, `package-lock.json`, `tsconfig.json`, `.npmrc` or `LICENSE.md` is modified, staged or untracked, before the build and again before packing; the files it copies from the package's folder are the ones git tracks, so a file `.gitignore` hides (a `src/.env.local`) never ships;
   - the release order above, and that the documentation names no other released version of this package (the CHANGELOG headings are the released versions);
   - for `@p2party/crypto`: Node 26, Emscripten 7.0.1 and every source pin; it compiles the production WASM, writes its SRI into `src/wasmLoader.ts` and into the crypto README with the CDN URL, and checks the provenance and the generated glue;
   - that the runtime modules import only their own files, Node built-ins and the packages they declare, and that only `@p2party/crypto` holds the WASM pin;
   - that an application installs the dependencies from their releases with `allow-remote=root`, that each release matches its `.sha512`, and that every entry loads by name with the network shut; `@p2party/session` also makes an identity offline and runs `examples/standalone-e2ee.ts`;
   - that the tarball holds exactly the staged files, and that its declarations type-check strictly in an application without the checkout's types.

   It writes `p2party-<name>-<version>.tgz` and its `.sha512` to the repository root. When the compiled WASM differs from the committed one, `@p2party/crypto`'s run rewrites `packages/crypto/src/wasmLoader.ts`, `packages/crypto/README.md` and the generated glue, and stops before packing: commit them and run it again.

4. Tag the commit `<name>-v<version>`, push the tag, and create the GitHub release with both files:

   ```sh
   gh release create <name>-v<version> p2party-<name>-<version>.tgz p2party-<name>-<version>.tgz.sha512
   ```

5. For a package with a build (all but the wallet), upload its files to the CDN and check them:

   ```sh
   npm run uploadcdn -w @p2party/<name>
   npm run verify:cdn -w @p2party/<name>
   ```

   The upload reads the release tarball, never a fresh build: every runtime file of its `lib/`, gzipped, under `<name>@<version>/`, immutable. It refuses to replace an object whose content differs. The check fetches each file back and compares the bytes.

The tagged workflow (`.github/workflows/release.yml`) runs steps 3 to 5 for a pushed tag when Actions are on, in three jobs, so that no token that can write and no secret is ever in a job where a dependency's code has run:

- **build**, read-only: installs the dependencies, compiles the WASM and checks that the generated crypto files, loader pin and README are unchanged, runs `npm run check`, and only then runs `release:pack`; the step that packs records the tarball's SHA-512 as a job output before anything else runs, and the job hands on only the tarball and its `.sha512`. No check runs after packing: a check runs dependency code (the test runner, linters, bundlers), which could otherwise replace the tarball and its `.sha512` together;
- **publish**, the only job that can write: no checkout, no install and no build. It checks the tarball against the digest the build recorded and against its `.sha512`, and the tag against the package's name and version, then creates the release with `gh release create --verify-tag`;
- **cdn**: installs the locked dependencies with `--ignore-scripts`, so none of their code runs before the upload, checks the tarball against the recorded digest and its `.sha512` again, and uploads it; only the upload step is given the CDN credentials. The uploader uses `@aws-sdk/client-s3`, the one dependency whose code runs there. `tests/scripts/releaseWorkflow.test.ts` reads the workflow and holds these properties; it runs the publish job's check against a swapped tarball.

## A dry run

Test the tooling in a scratch clone, never in the working tree: `release:pack` rewrites the crypto README and loader when the WASM changes. Serve a folder laid out like GitHub's release downloads on a local port above 5000, tag each package in the clone as you go, and point the run at the folder:

```sh
P2PARTY_RELEASE_ORIGIN=http://127.0.0.1:5873 npm run release:pack -w @p2party/<name> -- --dry-run
```

`P2PARTY_RELEASE_ORIGIN` replaces `https://github.com` in every release URL, the ones the packed manifests name as well, since npm only installs a URL a package names if the application lists the same URL. It is refused without `--dry-run`, by every script that reads it. A dry run writes `p2party-<name>-<version>.dry-run.tgz` and its `.sha512`; copy them into the folder under the release names (`<name>-v<version>/p2party-<name>-<version>.tgz`) for the packages after it. Nothing publishes a dry run's tarball: the publish job takes only `p2party-<name>-<version>.tgz` and refuses a manifest that names a URL other than a GitHub release of the p2party organization, and `uploadcdn` and `verify:cdn` refuse both kinds unless given `--dry-run` themselves. `P2PARTY_CDN_BASE_URL` points `verify:cdn` at another CDN, and `P2PARTY_RELEASE_TARBALL` names the tarball `uploadcdn` and `verify:cdn` read.
