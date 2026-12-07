# Contributing

Contributions and adversarial review are welcome.

## Development setup

Use a fresh recursive clone and the pinned release toolchain: Node 26.14.0, npm
12.2.3, Bun 1.4.5, and Emscripten 7.0.1. npm and `package-lock.json` are the
dependency authority. Bun runs the tests. Type checking uses the native
TypeScript 7 compiler. Rollup and ESLint use the TypeScript 6 JavaScript API.

```sh
git clone --recurse-submodules https://github.com/p2party/p2party-js.git
cd p2party-js
git -C packages/crypto/libsodium fetch --depth=1 origin 05de1ce8088d4281a6264800070baf4ddf17b6a4
npm ci
npm run build:wasm
npm run check
```

### Document a public API

Write the package README for a developer installing it in their own project.
Show the package's defining operation from setup through a result the reader
can check. For example, the crypto guide shows both sides of a key exchange
and when each side can destroy its keys. Explain which inputs the application
must supply, what can fail, and which state or resources it owns.

When an export or signature changes, run `npm run docs:api` and commit the
updated package references. `npm run check` checks them against the public
entry points. Try changed examples against the packed package before release.
For changes to framing, describe padding, traffic visible to an observer and
the cost on another transport. Give timings with the workload, runtime,
network conditions, sample count and a command that reproduces the run.

### Check test isolation

The ordinary Bun suite checks each file for timers it leaves running. To run
the same files in reverse order, use `npm run test:reverse`. To reproduce a
shuffled run, use `npm run test:shuffle -- 1345474613` with the
same Bun version. These commands use the regular test suite.

### Check Merkle proofs against the compiled WASM

After building the production WASM, invoke the bounded property check locally.
The optional argument chooses a nonzero 32-bit seed in decimal or hex.

```sh
bun scripts/local/merkleWasmProperties.ts
bun scripts/local/merkleWasmProperties.ts 0x51a70204
```

The suite verifies the binary against its recorded SHA-512 and exercises the
SDK's normal leaf, root, proof and verification wrappers. Seed `0x50325035`
selects 32 reproducible trees of 1–65 leaves. Synthetic chunks range from
0 to 512 bytes and include SHA-512 padding boundaries. An independent Node
SHA-512 calculation checks the root, including odd-node promotion. The
verifier checks selected first, last and interior leaves, then checks changed
payloads, roots and sibling hashes. Assertion messages identify the seed, case and tree size. Coverage is limited to those Merkle operations and bounds.
Production network traffic, memory sanitizers and the rest of the
cryptographic module are outside this suite.

## Building from source

Needed whenever you change the cryptography, and whenever you want to
reproduce the published artifact yourself. The release build reproduces the pinned WASM and fails rather
than emit an artifact it cannot attest, so the toolchain is exact. What you
reproduce is the tar inside a release's tarball, `gzip -dc <tarball> | sha512sum`:
the gzip stream around it depends on the zlib your Node links, and only an
official Node build writes the same one as CI
([Releasing](docs/releasing.md#the-same-bytes-from-a-local-build)).

| Requirement | Version                                                      |
| ----------- | ------------------------------------------------------------ |
| Node        | 26.x (exact major)                                           |
| npm         | 12.2.3                                                       |
| Emscripten  | 7.0.1, with `emsdk` on `PATH`                                |
| Submodules  | pinned libsodium (`git submodule update --init --recursive`) |

```sh
git submodule update --init --recursive
npm ci
npm run release:pack -w @p2party/crypto
```

`packages/crypto/src/libcrypto.wasm` is not checked in and the test suite
loads it from disk, so build it once before the first test run:

```sh
npm run build:wasm     # compiles libcrypto.wasm via Emscripten
npm run build          # builds every package into its lib/
npm test               # the suite runs under bun
```

Use only synthetic identities, room capabilities, PINs, snapshots, and files.
Do not use production signaling/CDN credentials, TURN secrets, user data, or
live room secrets in tests or reports.

Before opening a pull request:

- keep protocol changes fail-closed and document their threat model and wire
  compatibility;
- add focused tests for success, tampering, replay, cancellation, persistence,
  and failure paths as applicable;
- run `npm run check`;
- do not commit generated tarballs, local WASM binaries, credentials, or
  editor state; and
- use `npm run release:pack -w @p2party/<name>` only when validating a
  release candidate ([Releasing the packages](docs/releasing.md)).

Security reports belong at `security@p2party.com`, not in a public issue.

## Public history

`master` carries the public history. Push from this repository root. Each
package has its own `<package>-v<version>` tag. The workflow attaches a tarball
and its SHA-512 checksum to the GitHub release, stages the same tarball on npm
for owner approval and uploads the browser files to the versioned CDN path.
The release guide covers package order and the first publication of a new
package. [Releasing the packages](docs/releasing.md)

Start public changes from `master`. Keep older private research histories on
their existing branches, and bring reviewed changes across with selected
cherry-picks rather than merging private history into the public branch.

By contributing, you agree that your contribution is licensed under
Apache-2.0.
