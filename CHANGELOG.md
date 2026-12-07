# Changelog

All notable changes to the **p2party** SDK are documented here. This project
adheres to [Semantic Versioning](https://semver.org/) and the spirit of
[Keep a Changelog](https://keepachangelog.com/).

## First scoped package releases · 2026-12-07

**The `p2party` package stops at 0.24.1.** The SDK is now a set of packages under `@p2party/`, each released on its own with its own version, tag (`<package>-v<version>`), CHANGELOG and README: `@p2party/crypto`, `@p2party/protocol`, `@p2party/session`, `@p2party/net`, `@p2party/rendezvous`, `@p2party/rooms` and `@p2party/wallet`. Crypto, protocol and wallet started at 0.1.1. Version 0.1.2 adds worked examples to their package guides. Session, net, rendezvous and rooms start at 0.1.0. Each package’s CHANGELOG lists what changed since 0.24.1. No wire, storage or invitation change: the identity database and every stored record open as before. [Source layers](docs/layers.md) · [Releasing](docs/releasing.md)

### Where the entries went

| `p2party` 0.24.1                                              | Now                                                                                                                                                   |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `p2party`                                                     | `@p2party/session/identity`; `purge()` is in `@p2party/rooms`                                                                                         |
| `p2party/session`                                             | `@p2party/session`; the names of other layers are in `@p2party/protocol`, `@p2party/net` and `@p2party/rooms` ([list](packages/session/CHANGELOG.md)) |
| `p2party/room`                                                | `@p2party/rooms`                                                                                                                                      |
| `p2party/room-words`                                          | `@p2party/rooms/words`                                                                                                                                |
| `p2party/contact-verifier`                                    | `@p2party/session/contact-verifier`                                                                                                                   |
| `p2party/libcrypto.wasm`, `p2party/libcrypto.provenance.json` | `@p2party/crypto/libcrypto.wasm`, `@p2party/crypto/libcrypto.provenance.json`                                                                         |
| `p2party/room-testing`                                        | test code, not shipped                                                                                                                                |
| `p2party.min.js` on the CDN (`window.p2party`), CommonJS      | none: the packages are ES modules                                                                                                                     |

### Changed

- **Packages, in layers.** `packages/` holds one npm workspace per layer: `crypto` and `protocol`, then `session`, then `net`, then `rendezvous` and `rooms`, and the wallet beside them. A package imports another only by its name, through an entry that package exports, and only if its own `package.json` lists it; it never bundles it, so an application holds one copy of each package and one WASM loader. The lint rule (`scripts/layerRule.mjs`) refuses an import that points up, a path into another package's folder, an undeclared package, a path alias, a backslash and anything outside the known packages, in every import form of every source file; `tests/layers.test.ts` holds each way past an earlier version of the rule as a case it must refuse. The rule follows symlinks to where a path really leads, and no package's `src/` may hold a symlink: a link from the rooms' sources into the session's inlined a second session. A package's sources import only its `dependencies` and `peerDependencies`, never a devDependency; the session lists `idb`, which its database worker inlines, under `"p2party": { "inlines" }` with the worker's input and the reason. Only the files of that worker's bundle may import it: those the worker's input reaches and no entry reaches, so `import { openDB } from "idb"` in `src/session.ts` is refused by the rule and by the build (`scripts/rollupPackage.mjs`), which also refuses a worker that bundles a library not inlined into it, and an inlined library tied to no worker.
- **The rooms import the packages under them directly.** The injected `sdk` and `module` options are gone, and with them `src/rooms/sdk.ts`, which named what the rooms took from the session entry.
- **The wrong-way imports are gone, by moving code, not copying it.** The cryptography no longer imports protocol constants or session modules; the wire constants no longer import the cryptography (a test checks that the hash and tag lengths agree); the session no longer imports the rooms or the rendezvous room policy (`PqMode` is the session's); the network clients no longer import the rendezvous window reader; the identity database worker no longer imports the rooms' storage names.
- **A purge is told what to delete.** The database worker deletes the identity database and the databases and directories its caller names. `purgeStorage(targets, forget)` of `@p2party/session/internal`, an entry for `@p2party/rooms` alone, takes them and requires both, deleting nothing when one is missing or malformed, and `purge()` of `@p2party/rooms` names the rooms' (`ROOM_PURGE_TARGETS`). It deletes what 0.24.1's `purge()` deleted, in the same order (`packages/rooms/tests/purge.test.ts` holds the trace).
- **The database worker starts on the first database call.** Importing the identity entry in Node threw `Worker is not defined`; it now loads, and each database call there rejects with `DatabaseWorkerError`, as it does where a page may not start a worker. A page that never touches the identity starts no worker.
- **The store server is out of every client bundle.** It is in `server/store/`. The browser discovery example's one-tab trial, which runs both stores in the page, is `examples/browser-rendezvous/localTrial.ts`; `trial.mjs`, for a page that reaches real stores, no longer contains a store.
- **Each package is released on its own, to GitHub, npm and the CDN.** `npm run release:pack -w @p2party/<name>` builds one package in a fresh staging tree, checks it (release order, documented versions, for crypto the WASM build and its pins, imports, an install of its dependencies from npm, loading with the network shut, the tarball's files and declarations) and writes `p2party-<name>-<version>.tgz` and its `.sha512`. A package names each `@p2party` package it uses by its exact version on npm, the same in the repository and in the tarball, and `release:pack` refuses one whose dependency is not on npm at that version, is there with other bytes than its GitHub release (npm's `dist.integrity` against the release's `.sha512`), or is listed but its tarball not served yet, as npm does for some minutes after a new package's first version. No dependency may be a range or a URL. A package of another p2party repository is checked against that repository's release: the wallet's `@p2party/ledger-client` 0.7.2-testnet.2 against p2party-server's. An application runs `npm install @p2party/<name>`. The tag the owner pushes runs the workflow: a read-only build that runs every check before it packs and records the tarball's SHA-512 as it packs; the GitHub release, made once and never repaired; npm, where the tarball is staged by trusted publishing for the owner's approval, or found already there with the same bytes (a version npm is still processing fails the job with word to run it again); and the CDN under `cdn.p2party.com/<name>@<version>/`, which does not wait for npm. No job that can write, publish or upload runs dependency code before it does, and each refuses a tarball whose digest differs from the build's record. The first version of each package is published to npm by hand from its GitHub release ([Releasing](docs/releasing.md)). The WASM loader's default address is `crypto@<version>/libcrypto.wasm`.
- **A release ships committed bytes only.** `release:pack` stops when the package's folder, `scripts/`, the root `package.json`, lock, `tsconfig.json`, `.npmrc` or `LICENSE.md` has a modified, staged or untracked file, and then builds, checks and stages from `git archive` of the commit it started at, never from the working tree: an uncommitted export, an ignored `src/.env.local`, a package file marked `skip-worktree` and an edit made while it runs no longer reach a tarball (`tests/scripts/releaseSources.test.ts`). The release tooling itself runs from the checkout (`scripts/`, the crypto source pins, the `package.json` files and `node_modules`), and git reports no edit to a file marked `skip-worktree` or `assume-unchanged`: such a mark on a file of `scripts/`, `packages/*/scripts/` or a `package.json` stops it before it builds anything. A committed file the build rewrites (the crypto build writes a new WASM's SRI) is copied to the working tree to commit, and stops it before packing. A dependency's folder is compared between its tag and the commit, and `@p2party/crypto`, built for a dependent's declarations, carries the WASM of the crypto release it names, from that release's tarball. CI compiles the WASM for its checks itself.
- **A dry run cannot pass for a release.** A dry run reads the packages it uses from a registry on this machine (`scripts/releaseMirror.mjs`, named by `P2PARTY_DRY_RUN_REGISTRY` on a port above 5000), which is refused without `--dry-run`, and writes `p2party-<name>-<version>.dry-run.tgz`. The release jobs take only the release's name and a manifest that names every dependency by exact version, and the CDN scripts refuse a dry run's tarball. Since no manifest names a release URL any more, a dry run's tarball can no longer carry a local address into a release.
- **`npm publish` in a package's folder is refused, and says how a release is made:** through the tag workflow of `docs/releasing.md`, and for a package's first version, by hand from its GitHub release's tarball, which runs no script. It used to say that the packages are not on npm.
- **A release is `x.y.z`.** The tagged workflow refuses any other version before it builds, so the npm job stages every version under `latest` and no longer names a dist-tag for a prerelease, which could not reach it; `docs/releasing.md` no longer describes one.
- **The npm job's failures say what happened.** It takes a version for a package's first only when npm answers that it has no such package (E404); a lookup that fails otherwise stops the job, saying so, where it used to try the first-version path. Its E409 message names both causes, a new package npm is still processing and a version already staged and waiting for approval (npm does not list it until then, so a re-run before the approval stages it again), and `docs/releasing.md` describes that re-run.
- **Each file ships once.** The BIP-39 wordlist is `ENGLISH_WORDLIST` of `@p2party/crypto`, which `@p2party/rooms/words` imports; no `wordlist.json` ships beside it. The identity database's worker is carried by `@p2party/session/identity`, which starts it from a `blob:` URL; the file `db.worker.js`, which 0.24.1 also shipped and uploaded to the CDN and which nothing loaded, is gone. `release:pack` refuses a staged worker file.
- **Each package says its version.** The main entry of every package exports `VERSION`, read from its `package.json` (`tests/packageVersions.test.ts`); the WASM loader takes its CDN directory from it.
- **The wallet's logic is a package.** `@p2party/wallet` is the wallet of p2party.com without its pages, moved from p2party.com commit `e22e2ce`, with its tests. It carries no copy of the site's `crypto-policy.json`: the application passes the retired suites (`{ retiredReceives, retiredSignatures }`) to each function that checks one. It uses `@p2party/ledger-client` 0.7.2-testnet.2 from npm, the tarball of its p2party-server release; installing it needs no `allow-remote` setting.
- **The READMEs' import maps load.** Each package's README maps every entry it documents and every `@p2party` name those reach, at the release's CDN URL (the rooms' map lacked `@p2party/session/identity` and `@p2party/rooms/words`, so a page failed to resolve them). `npm run check` compares each map with what the staged builds import, and `tests/browser/importMaps.browser.mjs` loads each map in Chromium from the release tarballs, with no request leaving the machine.
- **The rooms report codes; the application words them and keeps the reload.** The rooms carry no sentence for a person, no tab storage key and no reload timing. Steps and failures reach the page as codes (`RoomStepReport`, `ConnectionProblem`, `VolunteerProblem`), and a vault's `snapshot(state)` gives the page what it keeps across a reload. p2party.com holds the words, the handoff rules and the 15 minutes, unchanged from 0.24.1.
- **One of each byte helper.** Hex and base64 are the platform's own (`toHex`, `Uint8Array.fromHex`, `toBase64`, `Uint8Array.fromBase64`, in Node 26, Bun, Chrome 140, Firefox 133 and Safari 18.2 or later), and the SDK's copies are gone. `@p2party/crypto` has the one join (`joinBytes`) and the one constant-time comparison (`bytesEqual`); `@p2party/protocol` has the one strict base64url reader (`fromBase64Url`) and the options that write it (`BASE64URL`). Over forty copies across the packages and the store server are deleted. `tests/byteEncodings.test.ts` checks the new code against vectors recorded from the old (`tests/fixtures/byteEncodingVectors.json`): every base64url reader accepts and refuses what it did, a descriptor field reads as its `atob` decoder read it, the invitation fields keep their codes and the WASM pin is written as before. The SHA-512 digest, the big-endian byte writer and reader, and random bytes are one each too: `sha512`, `ByteWriter`, `ByteReader` and `randomBytes` of `@p2party/crypto`, in place of about twenty one-line digests, the two writers and readers of the rendezvous schema and the session's checkpoints, and two random-byte fillers. Each gives the bytes it gave (`packages/rooms/tests/hashVectors.test.ts`, `packages/session/tests/hashVectors.test.ts` and the all-kinds vector of `packages/rendezvous/tests/canonicalSchema.test.ts`, recorded from the code before), and `tests/oneImplementation.test.ts` refuses another copy. Every fresh array of random bytes in a package that depends on `@p2party/crypto` is `randomBytes(n)`, in place of `crypto.getRandomValues(new Uint8Array(n))` at twenty-three places. Three kinds of copy stay, each for its reason: the admission-work search of `@p2party/net` calls WebCrypto's digest itself, as it runs from its own source text in a worker of its own; the identity database worker has its own constant-time comparison and random bytes, as a worker bundled whole imports no package; and the wallet, which does not depend on `@p2party/crypto`, has one SHA-512, one join and one comparison of its own, in `src/bytes.mjs`, and calls `crypto.getRandomValues` itself.
- **npm is installed from a pinned tarball.** Every workflow job that needs npm 12.2.3 downloads the registry's tarball of it, checks it against the SHA-512 the registry gives for it (`dist.integrity`, written into the step), and installs it offline with `--ignore-scripts`; `npm install --global npm@12.2.3` trusted whatever the registry answered and ran its scripts.
- **The tagged workflow's smaller gaps are closed.** The build job refuses a tag whose commit is not on `master`, before it installs anything; the CDN job, which holds the CDN secrets, restores no cache (`package-manager-cache: false`); the check that a released `package.json` names each package by its exact version covers peer and optional dependencies too, in the publish and npm jobs and in the release scripts; and CI checks that the WASM build leaves the crypto README unchanged, as the tagged build does.
- **One Node for every job that packs.** CI and the tagged workflow both set up the official Node 26.14.0. `npm pack` compresses with Node's zlib, and Homebrew's Node links the system zlib, which writes another gzip stream of the same tar: compare a local build with a release by `gzip -dc <tarball> | sha512sum`, which `release:pack` now prints too.
- **The packages are type-checked as an application sees them.** `npm run check` packs each package, the wallet included, and type-checks an import of each entry, and a default import of each entry, which must be refused, under every module setting an application may use: `bundler`, `preserve`, `node16`, `node18` (with `node16` and `nodenext` resolution), `node20` and `nodenext`, with `skipLibCheck` off (`scripts/checkConsumerTypes.mjs`); `release:pack` checks the packed tarball under the same settings. It also checks every pinned source of the WASM build and typechecks the store server.
- **The wallet has types.** `@p2party/wallet` ships its JavaScript as it is and, beside it, declarations emitted from its JSDoc when it is packed (`packages/wallet/tsconfig.types.json`, `types/`), which every entry's `types` names. Every export is documented with its types; the consumer check fails if one becomes `any`.
- **ES modules to TypeScript too.** Without `"type": "module"`, TypeScript under Node16 and later resolution read each package's `.d.ts` files as CommonJS: `import crypto from "@p2party/crypto"` type-checked and then failed in Node, and with `skipLibCheck` off under `node16` or `node18` an application of `@p2party/net`, `rendezvous` or `rooms` got 50 errors inside their declarations, which imported the other packages' ES module declarations from CommonJS (TS1479, TS1541, TS1542). Every declaration a package ships is now an `.d.mts`, an ES module whatever `package.json` says, whose relative imports name `.mjs` files, as an ES module import must: the build writes it in place of each `.d.ts` TypeScript emits, and changes only the import paths (`scripts/rollupPackage.mjs`, `writeModuleDeclarations` of `scripts/packageDeclarations.mjs`). A tarball holds no `.d.ts`, and staging and `release:pack` refuse one that TypeScript would read as CommonJS.

### API

- `@p2party/rooms`: `enterThroughDoor` and `joinByLink` no longer take `sdk` or `module`.
- `@p2party/rooms`: `connectionProblemWords`, `roomStepWords`, `describeProblem`, `takeGroupHandoff`, `forgetRetiredHandoffs`, `vault.handoff`, `ROOM_RELOAD_MINUTES`, `roomReloadDeadline`, `freshRoomReload`, `isDocumentReload`, `hex` and `unhex` are gone (for the last two, `bytes.toHex()` and `Uint8Array.fromHex(text)`); `VolunteerProblem` has `buffer`, for a volunteer that could not forward a record; `CONNECTION_PROBLEMS`, `ROOM_STEP_CODES`, `problemOf`, `retryHelps`, `vault.snapshot`, `readVaultClaim` and `VaultClaim` are new. `onStep`, `onError` and `onProgress` receive codes, and `GroupReload.create` and `restore` take `{ lifetimeMs }` ([rooms CHANGELOG](packages/rooms/CHANGELOG.md)).
- `@p2party/session`: `createRoomFileCodec`, `MAX_ROOM_FILE_WRITE` and `RoomFileProgress` are `createFileCodec`, `MAX_FILE_WRITE` and `FileProgress`, with no alias. The type `RoomPqMode` is now `PqMode`. A session given an unknown post-quantum mode or ratchet root suite throws `pqMode: unsupported PQ mode` or `pqMode: unsupported ratchet root suite`, no longer `roomPolicy: …`. Decoding a room policy still throws `roomPolicy: unsupported PQ mode`.
- `@p2party/crypto`: `ByteWriter`, `ByteReader` (with the types `ByteRefusal` and `ByteFailure`) and `randomBytes` are new; `sha512` names a missing WebCrypto. `bytesEqual` is new and `joinBytes` refuses a part that is not a Uint8Array; `concatBytes`, `concatUint8Arrays`, `uint8ArraysAreEqual`, `uint8ArrayToHex` and `hexToUint8Array` are gone (none was exported by 0.24.1). `@p2party/protocol`: `fromBase64Url` and `BASE64URL` are new. `@p2party/rendezvous`: `bytesEqual` is gone; use `@p2party/crypto`'s. `@p2party/wallet/format`: `BASE64URL` is new.
- `@p2party/session/identity`: `purge` is in `@p2party/rooms`; `purgeIdentity` deletes the identity alone. `@p2party/session/internal` exports `purgeStorage(targets, forget)` for `@p2party/rooms`, and no application imports it; it is not covered by semver and may change in any release, including a patch. `./identity` has no default export: import `p2party` or the names. `DatabaseWorkerError` takes an optional `{ cause }`. When the worker cannot start, the error says that the page's Content-Security-Policy most likely lacks `worker-src blob:`, with the browser's error as its `cause` (0.24.1 said `the database worker failed: unknown error`), and when the browser refuses it at once, its object URL is revoked.

### Tests

- **The door's window of 30 refusals is tested by itself.** The test of 50 concurrent wrong-PIN knocks passed with no window at all: the cap of two knocks in flight turned 48 away first. The knocks now arrive two at a time, so only the window can refuse them, and exactly 30 handshakes run before the door is busy (`packages/rooms/tests/doorSession.test.ts`); a second test holds 50 concurrent knocks to two handshakes.
- **The link-door browser suite measures the join, not the server's knock limit.** A signaling server admits 10 door knocks a minute from one address, and on a local stack every page knocks from 127.0.0.1, so a `roomLinkDoor` run started within a minute of another waited out the server's budget (about 35 s a join). The harness notes each run's last knock per server, `knockWindow` waits a minute after it before the suite starts, each measured arrival fails if the server turned a knock away as busy, and the revoked-door case asserts `DoorAbsent`. `roomSeats`, which knocks twice per case, still exceeds the budget on its own.

## [0.24.1] - 2026-12-06

A guest that joins by words and a PIN, or by a link's backup way in, can now connect from a phone on a mobile network to a computer behind NAT: the room's links may use the address lookup of the operator whose door the browser reached, when the person agreed to it. No wire, storage or invitation change against 0.24.0. **API:** rooms take `confirmContactedLookup`; `p2party/room` exports `consentedLookupUrls`; `DoorInstance.operator` carries `name` (a type change for an application that builds directory entries by hand). Needs p2party-server 0.13.0, as 0.24.0 does.

### Fixed

- **A room's links had no address lookup after a door.** Every room connection of a guest by words, or by the link's door, named no ICE server: the room's lookup servers were only what `confirmLookup` returned, which is nothing for a door join, so a phone on 5G and a computer on Wi-Fi never connected (production, 6 December). A room now takes `confirmContactedLookup(entries)`, synchronous: with the lookup on, it is given the signed directory entries of the operators this browser contacted for this room (a guest by knocking at the door, a holder or the coordinator by holding it) and returns the lookup URLs the person agreed to. Only those are added, and they still pass the R1 filter (`DoorOperators.lookup`). Without the option nothing is added; with `useStun: false` it is never asked. The rationale is consent: the person agreed to this operator's lookup server, the consent a link's lookup after an introduction uses, and it is the operator this browser already reached for this room. That STUN server sees the browser's public address, which may differ from the address its connection to the operator came from (through a proxy, or a VPN that carries only some traffic). Tests: `tests/room/roomStartup.test.ts` (without the option nothing is added; a callback that returns nothing adds nothing and is given the contacted operator's entries; the agreed operator's URL once it was contacted; another contacted operator's lookup is not added, even one at the agreed host; `useStun: false` never asks).
- **A link reads the room's lookup servers when it builds a connection.** A guest's first link is made right after its room, before the signed directory has loaded. It now reads the list each time it builds a connection, so with `useStun: "auto"`, once its own candidates show no public address, it turns to the lookup with the list as it is then. With the option set, the directory starts loading when the guest's room is made and when a holder reports its door, so a link that uses the lookup at once (`useStun: true`, or a fresh scout) has it too. No link waits. Tests: `tests/room/roomStartup.test.ts`, a guest's first link with the directory arriving after the link was made, `"auto"` and `true`; each fails if the list is read once, or the directory loads late.

### API

- `DynamicGroupOptions.confirmContactedLookup?(entries: readonly DoorInstance[]): readonly string[]`.
- `consentedLookupUrls(agreed: IntroductionLookup, entries)` in `p2party/room`: of an entry whose operator is the one agreed to (the same name; the same key when the consent names one), the URL agreed to, or without one a lookup at that operator's own hosts; at most one. `introducedLookupUrls` keeps its origin and store checks and returns `consentedLookupUrls` of its entry; it and `previewIntroductionLookup` share one operator match. Tests: `tests/room/roomLookup.test.ts`.
- `DoorInstance.operator` now has `name`, as the signed descriptor does. A directory an application ships must keep it, or no lookup matches.
- `DoorOperators.contactedEntries(directory?)`: the signed directory's entries of the operators this browser contacted for this room. Tests: `tests/room/doorAnnouncements.test.ts`.

### Release verification

- `npm run check` (lint, format, typecheck, tests and the standalone session example): 1,647 tests pass and 7 skip, in 156 files.
- `npm run release:pack` rebuilt the production WASM byte for byte; its SRI is unchanged from 0.24.0, `sha512-eS7LTwd7DqHT7EKmkHMrMlYw13U2ul8kC+MsMHa71QzRIrspKBvE0XE1PnsMvx0zWMu8ESxT6hZYZv1IOBPSIQ==`.
- The site's `e2e/one-room-stack.sh` against p2party-server 0.13.0, every scenario, Chromium at 390x700, with the stack's lookup operator signing the operator name production signs: on the link's door and on the words door, the room link between the guest and the maker names the door operator's lookup server on both pages. With 0.24.0 both checks failed: the link named no ICE server. From Join until the composer is enabled: link through the stores 5,049 ms (its lookup now runs, as in production), stores blocked 2,339 ms, words and PIN 1,095 ms, reload during a words join 49,168 ms, coordinator of two back after a reload 7,122 ms, then a link join 3,323 ms.
- Not verified in WebKit: in this headless WebKit no guest joined a room by any way in (the page stops after "Secure connection ready"), with 0.24.0 and the site before this change as well.

## [0.24.0] — 2026-12-06

The SDK is now three entry points: the account identity (`p2party`), rooms kept by their members (`p2party/room`) and the store-free protocol-4 session (`p2party/session`). The named rooms and everything that spoke signaling protocol 7 are removed. This release needs p2party-server 0.13.0, which speaks signaling protocol 8 only. It follows nine pre-releases, 0.24.0-room.0 to 0.24.0-room.8; what each one changed is kept below, in its own section.

### Breaking

- **Removed: signaling protocol 7, the signaling and WebRTC APIs, the named rooms and Redux.** The main entry no longer connects to a signaling server, joins named rooms, sends or receives messages, resumes an outbox or keeps an address book or blacklist. The RTK Query signaling and WebRTC APIs, the named-room handlers, the Redux store with its slices and selectors, and the `@reduxjs/toolkit` dependency are deleted: the package has no runtime dependencies. Named-room links and 24-word invitations no longer open, and the named rooms' WebRTC frames (tags 3, 4, 6, 8 and 9) are no longer sent. Every removed export is listed under [0.24.0-room.7](#changes-verified-in-0240-room7).
- **Replaced by: the identity, `p2party/room` and `p2party/session`.** The main `p2party` entry keeps the account identity, its recovery-phrase backup and the purges, and opens no connection. Rooms are `p2party/room`: a certified member list kept by the members, entered by an invitation link or by two words and a PIN at a door a member holds, with every text and file sealed for one recipient alone. `p2party/session` keeps the protocol-4 handshake, Double Ratchet and message cryptography; `createSession`, `restoreSession`, `generateSessionIdentity`, `SessionReplayError` and `WIRE_CHUNK_FRAME_LEN` are imported from there, no longer from the main entry. [Getting started](docs/getting-started.md) · [Room API](docs/room-api.md) · [Design and wire](docs/one-room.md)
- **Storage: the identity database moves to schema 27, and the identity is kept.** The upgrade keeps the wrap key, the signing identity and its revision and derivation records, so the same public key and backup status come back. It deletes every other store and row: messages, chunks, the outbox, the address book, the blacklist, rooms, PIN attempts and the X25519 identity. It cannot be rolled back: once a browser has opened the database with 0.24.0, or with a pre-release from 0.24.0-room.7, older SDKs cannot open it, and the identity is unreadable to them until the newer SDK runs again.
- **Server: p2party-server 0.13.0 (signaling protocol 8).** That server refuses protocol 7 and has no named rooms. Peer wire protocol 4 is unchanged.
- **Pre-release links and saved rooms are retired.** Room links begin `p2party-group-blind-v5.`, membership records are version 6 and reload handoffs live under `p2party.groupReload.v4`, so links, saved rooms and handoffs of earlier pre-releases do not open; `isRetiredRoomLink` recognises them. An application built on a pre-release finds that pre-release's own breaks in its section.

### Release verification

- `npm run check` (lint, format, typecheck, tests and the standalone session example): 1,632 tests pass and 7 skip, in 155 files.
- `npm run release:pack` rebuilt the production WASM byte for byte; its SRI is unchanged from 0.23.0, `sha512-eS7LTwd7DqHT7EKmkHMrMlYw13U2ul8kC+MsMHa71QzRIrspKBvE0XE1PnsMvx0zWMu8ESxT6hZYZv1IOBPSIQ==`. The pack checked every file in the tarball, the session and room entry points and the strict consumer types.

### Dependencies

- Development dependencies at their latest within each major: `@aws-sdk/client-s3` 3.1185.0, `@rollup/plugin-commonjs` 29.1.0, `@rollup/plugin-json` 6.2.0, `@rollup/plugin-terser` 1.1.0, `rollup` 4.70.0, `globals` 17.15.0, `prettier` 3.10.2 and `fake-indexeddb` 6.2.9, with `minimatch` 11.0.10 in the lockfile (GHSA-3924-r96c-gp9w, low). Built at the same version, the rollup outputs are byte for byte those in the 0.24.0-room.8 tarball, which the previous versions built.
- TypeScript stays at 6.0.3 for the build and the declarations: TypeScript 7.0.2 ships no compiler API, so `@rollup/plugin-typescript` fails to load (`TypeError: Cannot read properties of undefined (reading 'ES2015')`), typescript-eslint refuses it ("typescript-eslint does not support TS 7.0") and the release script's `ts.preProcessFile` is undefined. Typechecking already runs on 7.0.2 (`typescript-native7`).

### Changes verified in 0.24.0-room.8

A join by link finishes privately in about half the time and no longer knocks on the link's door while it does; `purge()` leaves a page's own rows alone and takes every form of the old plaintext key. No wire, storage or invitation break against 0.24.0-room.7. **API:** `DynamicGroup` gains `scout()`, which an object standing in for a room must have; `offerLink` runs `afterAccept` after it told the newcomer "joined"; `connectBlindPeer` takes an optional `loading`. Needs p2party-server 0.13.0 (`fix/door-review-server` `b5b09e8`). **No rollback:** once a browser has opened the database with 0.24.0-room.7 or later (schema 27), an older SDK cannot open it. The identity is not lost, but it is unreadable until the newer SDK runs again (`docs/getting-started.md`).

- **A guest is told "joined" at once.** The coordinator said it only after its own work after an admission (a member link's coordinator prepares its room's standby there, for up to 15 s), and the guest, already admitted, waited up to 3 s for the word. The coordinator now says it as soon as the room certified the guest; a failure in the work after no longer sends a refusal to a guest that was admitted. Test: `tests/room/doorCarrier.test.ts`, the guest told within 2 s while the room still works (it waited 2.3 s and more before).
- **A reset of a pair's prekeys recovers.** With "joined" at once, `roomReload.browser.mjs` (a member reloads in a room of two while someone arrives) failed in about half its runs: the reloaded member's texts never reached the coordinator. The coordinator had no record from the member's earlier page, so it did not see the reload and counted prekeys at the member that the new page did not hold. When the member asked for prekeys, the coordinator reset the pair (dropped the member, sent a fresh batch), and the member answered the reset (dropped the coordinator, took the batch, sent a batch of a newer generation). Reading that newer generation, the coordinator wiped its prekeys toward the member, including the batch the member now held: every capsule then named a prekey it no longer had, and each re-seal and each later reset ended the same way. A newer generation from a peer now wipes them except the first one after this member dropped that peer, which answers the drop (`src/groupEnvelopes.ts`). The earlier order hid it: the arrival waited for "joined" until the member was back. Tests: `tests/groupEnvelopes.test.ts` (it failed with `GroupEnvelopeUnknownKey`); the case in `roomReload.browser.mjs`, 6 of 6.
- **A room of two gets its standby.** A coordinator that allows direct links makes a member its standby only with that member's consent, and tried before it stored the consent the member's request carried; nothing tried again, so the standby was never prepared and the coordinator waited out the 15 s limit after each admission before serving the next guest, who went to the door. It now prepares the standby once the consent is stored. Test: `tests/browser/roomLinkPrivate.browser.mjs` (new; the link's stores and its door both up): the guest is admitted by the introduction and opens no socket to the door, the standby is ready at once, a second guest is admitted by the introduction too. Before these two changes the first guest went through the door at 6 s; with only the first, the standby was never ready and the second guest went through the door.
- **A coordinator of two that reloads finds its standby.** With the standby prepared, the other member of a room of two holds the coordinator's succession, and takes the room over when the coordinator is away past its grace, as after a reload. The restored coordinator skipped the head check in a room of two (0.24.0-room.6: the other member alone cannot change the room), kept coordinating at the old head, and the room was lost (`roomReload.browser.mjs`, coordinator in a room of two, 2 of 2). The checkpoint now names the head at which the standby acknowledged the succession (`GroupCheckpoint.standby`), and a coordinator restored at that head checks its head like a member of a larger room; the standby serves its return, so a coordinator of two that reloads comes back as the member and the other coordinates. Tests: the suite's coordinator cases in rooms of two, 3 of 3.
- **Measured, not changed: a coordinator that goes within about 0.35 s of a join.** The room prepares the coordinator's successor after each join, with the newcomer's vote once it is seated: 313 to 364 ms after every member is ready in a room of three. A coordinator that reloads before then leaves nobody to hand the room to, and the room is lost (`roomReload.browser.mjs`, coordinator in a room of three, right after joining). Before, the newcomer's 3 s wait for "joined" kept the suite from reloading so early; by the order of the code the window was there too, but no run measured it. The suite now reloads a coordinator once `standbyReady` is set, and prints how long that took.
- **The admission work runs in a worker.** A guest's free introduction may first solve the operator's admission work (19 bits of SHA-512). Chromium resolves a WebCrypto digest without giving the page's event loop a turn, so `solveAdmissionWork` was one long task: 0.2 to 1.7 s on an Apple M2 Max, up to 5.1 s at a quarter of its processor. It now searches in a worker of its own, made from the search function's source (a blob URL: a page's `worker-src` must allow `blob:`, as p2party.com's does), with the same native digest; a cancelled search terminates it. Where no worker can run (Node, a content policy that refuses it) the search runs on the calling thread and gives the event loop a turn every 8 ms. The difficulty, nonce space and 30 s limit are unchanged. A room's introduction starts loading the introduction module before the reservation and hands the load to `connectBlindPeer`. Tests: `tests/utils/admissionWork.test.ts`, with a digest that resolves as Chromium's does: the event loop never held 50 ms, in a worker and without one (475 ms before); `tests/room/groupIntroduction.test.ts`, the module loading before the work is asked for. In Chromium, with and without the worker, no long task remains.
- **Each side looks at its candidates while the browsers meet.** With `useStun: "auto"` (the site's setting) the room's link looked at this browser's own candidates first, for up to 1.5 s, once the introduction had ended: the member's offer waited for its gather, the guest's answer for a scout connection, about 130 ms each on loopback and more on a phone. An introduction now calls the room's new `scout()` as it begins, the member when it found the opening and the guest when it claimed it, and the link made after takes that look if it is younger than 30 s (`SCOUT_FRESH_MS`: longer than the 11 to 14 s an introduction took on the owner's iPhone on 5G; a link made later looks again, since the browser may have changed networks). The guest's own look and the early one are one function (`scoutCandidates`). Tests: `tests/room/groupIntroduction.test.ts`, each side scouts before the introduction meets; `roomLinkPrivate.browser.mjs`, after its introduction each side makes one connection, the room's link (two before).
- **Measured together** with the site's build (p2party.com `55326b0`, SDK modules replaced and given timing marks; Chromium at 390 by 700, loopback, p2party-server `b5b09e8`), Join to the room's composer: 3,691 ms mean in 5 runs, the door contacted in none (0.24.0-room.7: 6,971 ms in 6 runs, the door contacted in 5). The wait for "joined" went from 3,002 ms to 4 ms, the room's invitation from 140 ms to 13 ms and the guest's answer from 129 ms to 4 ms. The table is in `docs/one-room.md`.
- **`purge()` keeps a page's own rows under the old generic names.** Releases before 0.24.0-room.7 kept rows in localStorage under `publicKey`, `secretKey`, `peerId`, `challengeId`, `challenge` and `signature`. `purge()` removed whatever was there; it now removes such a row only when its value has a form one of those releases wrote, read from their writers (0.2.7's RSA-PSS pair in PEM and its 512-byte signature; from 0.4.13 Ed25519 keys and signatures in hex, from 0.18.0 the post-quantum identities and proofs; UUIDs; 64-hex challenges; "" on every reset), all through one hex matcher. Under `secretKey`, which held the plaintext account key, it removes anything that may be key material: hex or base64 of any length, or a value with a PEM block; only a value that is none of these (a sentence, a JSON setting) stays. Tests: `tests/purge.test.ts`, each form removed and a page's own values kept; `tests/browser/storage.browser.mjs`.
- **`ControlRecordOutOfOrder`.** A control record with another number than the next closed its link with "Invalid control record order." It now rejects with `ControlRecordOutOfOrder` (exported from `p2party/room`), which keeps `got`, `expected` and `lastSent` (this end's last record on the lane, -1 before its first) and says them in its message, as the link's cause. Test: `tests/room/controlLane.test.ts`.
- **The browser harness keeps a held link's messages in order.** `roomWordsReload.browser.mjs` failed about once in ten runs with a control record out of order on the arrival's first link after its reload, the link the harness holds back 4 s (`hold`). The hold gave each message a timer of its own, and a timer's delay is a whole number of milliseconds, so a message less than 1 ms behind another could come first: 11 of 20 bursts of 200 messages on a loopback channel had messages swapped. The room's control lane was right to refuse them. The hold is now one queue with one timer (`holdMessages`). Test: `tests/browser/roomHold.browser.mjs`, no message swapped in 40 bursts. With it, `roomWordsReload.browser.mjs` ran 10 times (40 joins by words, 30 of them reloaded): no control record out of order, and 39 arrivals in. The other reloaded as it knocked; its new knock, 317 ms later, was told the room is busy (most likely p2party-server's one open knock per door and network, with the old page's knock still open; the harness does not record the holder's side), and the harness gives a words arrival no patience, so it stopped instead of knocking again 2 s later as a page with patience does.
- **Reused, extracted, deleted.** The worker runs the same search function as the page (its source, not a copy) with the native WebCrypto digest; `Blob`, `URL.createObjectURL` and `Worker` carry it, nothing is bundled. One hex matcher serves every old localStorage row. Extracted: `scoutCandidates` (the guest's own look and the early one), `needsLookup` (what a look decides) and the harness's `holdMessages`. Deleted: the link's own scout controller, `connectBlindPeer`'s second module load in a room's introduction, and the hold's timer per message.
- **Docs.** `docs/one-room.md` section 2.3 says what p2party-server `b5b09e8` keeps for a door: three unlogged tables keyed by `HMAC-SHA-512(day key, locator)`, a grace of 120 s, knocks and signals of 60 s, and as a relay grant's principal only `SHA-512("p2party/relay/account/v2\0" ‖ hex(public key))` of an Ed25519 account key each door socket holds in memory; it used to name a principal the server no longer stores. `docs/getting-started.md` gains the rollback note above and the purge's rule for the old rows; `docs/room-api.md` and `docs/session-api.md` describe the timing changes and the worker.

### Changes verified in 0.24.0-room.7

A link's automatic door knocks on production's directory, links between members on one network stay up, an arrival whose admission ended says why, and `purge()` removes everything the library stores. **API break** against 0.24.0-room.6: the named rooms and the main entry's protocol-7 API are removed (below). Needs p2party-server 0.13.0 (`fix/door-review-server` `b5b09e8`, signaling protocol 8 only); its served descriptors are byte-for-byte those of `8452386`, so the fixtures stand.

- **A link's door knocks where production lists it.** `joinByLink` filtered the directory down to the link operator's signal instances and handed that list to `enterThroughDoor`, which filtered it again by the origin of the link's stores to find the operator's key. Production lists the hosted stores at an origin with no signal role, so the second pass found nothing and a guest whose private introduction failed never knocked ("Nobody who can let you in is online now."). `enterThroughDoor` is now given the whole directory and finds the door there, once; `joinByLink`'s own list only says whether there is a door and which origins it contacts. Tests: `linkDoorAdmission.test.ts` and `roomLinkDoor.browser.mjs` (`production`: stores at an origin with no signal role, signaling at another, one key, stores blocked; Join to certified in 1.6 s).
- **A peer-reflexive remote is accepted on a link that may not use a relay.** The relay check closed every link whose selected remote was peer-reflexive and unnamed, and Chromium shows no address for one: two members on one network (mDNS names, Chromium's default) never kept a link, nor would phones behind a carrier's endpoint-dependent NAT. It protected nothing a member linked directly cannot already do. Two rules remain: a relayed candidate at either end, and a remote address the browser shows that is a known relay's (grant, `roles.relay.addresses`, or a literal address in a relay URL), whatever type the peer claimed. The signalled-address bookkeeping only the removed rule used is gone. R1 is restated in `docs/one-room.md` and `docs/room-api.md` as what it holds and its limit: a member that came in privately never asks that operator for a relay or lookup and never selects a path through its own relay or to a published relay address; a malicious member it links to directly learns its address and could route through a relay to show it to the operator; per-grant peer scoping in coturn is the later backstop. `roomMdns.browser.mjs` is now pass/fail: in both mDNS shapes (both ends resolve, only the member resolves) the member is admitted and the link stays up past every check, 6 of 6.
- **`AdmissionEnded`.** An arrival whose admission ended before it was seated rejected with a bare `Error` ("The room did not admit this browser."), which read as `failed`. It now rejects with `AdmissionEnded`, an `IntroductionError` with the problem `link` (its link to the coordinator closed first; the link's reason is the `cause`), `retired` (the room removed it) or `introduction-ended` (the coordinator refused it, the wait was for an invitation the room no longer holds, or a returning member's carrier ended first). A link closed by an error in its handshake or its read loop keeps that error as the cause of its reason, so the chain shows what the arrival could not read.
- **The lost arrival after a reload (measured, not fixed).** Of about 45 reloads during a join by words and PIN (`roomWordsReload.browser.mjs`, moments `answered` and `opened`, 4 s hold), one lost its arrival: on the path where the old link is still connecting, the new link came up and closed 12 s later with "The peer's group message could not be verified.", that is, the arrival's frame handler threw on a frame from the coordinator. The inner error was then discarded; it is now kept as the cause, and the harness records the chain. 18 further runs, 10 of them under CPU load, did not reproduce it.

#### Removed

The named rooms and everything that spoke signaling protocol 7 are removed: signaling server 0.13.0 (p2party-server `b5b09e8`) refuses protocol 7 and has no named rooms, so nothing could answer them. Rooms are `p2party/room`, on signaling protocol 8. No backward compatibility and no deprecated aliases.

- **The main `p2party` entry keeps only the account identity, its backup and the purges.** Its default export now has `setWasmSourceUrl`, `setAllowedIdentitySigningSuites`, `setContactSignatureProvider`, `validateMnemonicWords`, `createRecoverableIdentity`, `restoreIdentityFromMnemonic`, `getIdentityBackupStatus`, `purgeIdentity`, `purge`, the error classes `InvalidRecoveryPhraseError`, `StorageFailedError`, `DatabaseUnavailableError`, `DatabaseUpgradeBlockedError` and `DatabaseWorkerError`, `MAX_CHUNK_SIZE` and `VERSION`. It opens no connection, and `window.p2party` is no longer assigned (the UMD bundle still defines it).
- **Removed from the main entry, with no working server:** `connect`, `connectToSignalingServer`, `disconnectFromSignalingServer`, `disconnectFromRoom`, `disconnectFromAllRooms`, `disconnectFromPeer`, `joinRoom`, `joinNamedRoom`, `waitForRoom`, `waitForPeers`, `observeRoomConnection`, `onMessage`, `sendMessage`, `channelRecipients`, `listPendingMessages`, `observePendingMessageResults`, `resumePendingMessages`, `cancelPendingMessage`, `readMessage`, `onReceiveStorageError`, `getTransferAcks`, `getSendChunksCount`, `cancelMessage`, `createTransferId`, `deleteMessage`, `purgeRoom`, `allowConnectionRelay`, `onlyAllowConnectionsFromAddressBook`, the address book and blacklist calls (`addPeerToAddressBook`, `getPeerAddressBookEntry`, `getAllPeersInAddressBook`, `getAllPeersInBlacklist`, `deletePeerFromAddressBook`, `blacklistPeer`, `getPeerIsBlacklisted`, `removePeerFromBlacklist`), `getAllExistingRooms`, `getRoomStats`, the Redux `store` and its selectors (`commonStateSelector`, `signalingServerSelector`, `roomSelector`, `keyPairSelector`), the named-room calls on the main entry (`normalizeNamedRoomName`, `generateNamedRoomName`, `createNamedRoom`, `generateNamedRoomPin`, `deriveNamedRoom`), the room capability and invitation codecs (`encodeRoomCapabilityBase64Url`, `decodeRoomCapabilityBase64Url`, `decodeRoomCapability`, `normalizeRoomCapability`, `encodeRoomInviteFragment`, `decodeRoomInviteFragment`, `encodeRoomCapabilityWords`, `decodeRoomCapabilityWords`, `ROOM_INVITE_WORDLIST_ID`), the named room policy (`DEFAULT_ROOM_POLICY_V2`, `encodeRoomPolicyV2`, `decodeRoomPolicyV2`, `canonicalizeRoomPolicyV2`, `hashRoomPolicyV3`, `roomPoliciesEqualV2`, `validateRoomPolicyV2` and the cover bounds `MIN_COVER_CADENCE_MS`, `MAX_COVER_CADENCE_MS`, `MAX_COVER_LANES`, `MAX_COVER_FRAMES_PER_CELL`, `MIN_COVER_SLOT_MS`), `MIN_CHUNKS`, `MIN_CHUNK_SIZE`, `MIN_PERCENTAGE_FILLED_CHUNK`, `MAX_PERCENTAGE_FILLED_CHUNK`, `ROOM_URL_LENGTH`, `MessageType`, `MessageCategory`, `MessageDeliveryError`, `SignalingVersionMismatchError`, `RemoteRoomRevocationUnconfirmedError`, `InvalidMessageHashError`, `InvalidTransferIdError`, `MissingMessageIdentifierError`, `ReceiveIntegrityError`, `setDebugLogging`, `getCoverTimerSource`, the key primitives `sign`, `verify`, `generateKeyPair`, `newKeyPair`, `generateMnemonic`, `keyPairFromMnemonic` and `validateMnemonic`, and the signaling message types (`WebSocketMessage*`, `State`, `Room`, `Peer`, `Channel`, `Message`, `RoomData`, `UsernamedPeer`, `BlacklistedPeer`, `UniqueRoom`, `RoomStats`, `SignalingState`, `KeyPair`, `RoomPolicyV2`, `TransferAck`, `PendingMessage`, `ReceiveStorageError`, `PurgeMembershipResult`).
- **Moved, not removed:** `createSession`, `restoreSession`, `generateSessionIdentity`, `SessionReplayError` and `WIRE_CHUNK_FRAME_LEN` are imported from `p2party/session`, where they always lived.
- **`purge()` and `purgeIdentity()` are local only, and `purge()` removes everything the library stores.** They no longer ask the signaling server to unlink named-room memberships, and resolve with nothing (no membership receipt). `purgeIdentity()` deletes the signing key and the derivation record. `purge()` deletes those and the identity's database; the rooms' reload database (`p2party-private-group-reload`); the received files in the origin's private file system, the rooms' (`p2party-room-files`, which 0.24.0-room.6 left behind) and those the named rooms of older releases received; the room rows in localStorage (`p2party.lookup-directory.v1`, `p2party.introduction-operators.v1`) with the rows older releases kept there (`publicKey`, `peerId`, `challengeId`, `challenge`, `signature`, each named room's `…-onlyConnectWithKnownPeers`, and `secretKey`, the plaintext account key of releases before July 2026); and this tab's reload handoffs in sessionStorage (another tab's stay until it closes). Every step runs; a file the browser keeps makes it reject with `StorageFailedError`, whose `failures` now name each entry by `path` (for example `p2party-room-files/<room>`) instead of `merkleRootHex`. Close the page's rooms before a purge: a room still open keeps writing. The names live in one module, `src/room/browserStorage.ts`, which the rooms' writers and the purge import. `restoreIdentityFromMnemonic()` and `createRecoverableIdentity()` only write storage: they no longer disconnect signaling or tear down room transports. Tested through the database worker (`tests/purge.test.ts`) and in Chromium (`tests/browser/storage.browser.mjs`: every database, directory and row gone, the page's own kept).
- **Deleted modules:** the Redux store, slices and listener middleware, the RTK Query signaling and WebRTC APIs (`src/api/signalingServerApi.ts` and all of `src/api/webrtc`), 35 named-room handlers, the signaling utilities (attempt, room-operation and reconnect lifecycles, heartbeat watchdog, ingress queue, frames, room request and leave coordinators, roster reconciler, purge memberships), `src/roomInvite.ts`, `src/roomPinVault.ts` and `src/roomPinAttempts.ts`: 94 source modules and 116 test and test-support files. `src/blindRendezvous/roomInviteV4.ts` parses only `v4.` blind invitations now.
- **The database holds the account identity and nothing else; its upgrade keeps the identity.** Schema version 27 has one store, `meta`. Upgrading an older database keeps the wrap key, the signing identity, its revision record and its derivation record as they are, so the same public key and backup status come back, and deletes every other store and row: messages, chunks, the outbox, the address book, the blacklist, rooms, PIN attempts and the X25519 identity. The unversioned identity record of releases before 0.14.5 becomes revision 1 in the upgrade, as the reader of 0.14.5 to 0.24.0-room.6 turned it on its first read; that reader is gone. One older form is not carried over: the plaintext key releases before July 2026 kept in localStorage (`publicKey`, `secretKey`), which only the removed `connect()` adopted. It stays where it is until `purge()` deletes it. Tested in Chromium (`tests/browser/storage.browser.mjs`): a schema-26 database written the way 0.14.5 to 0.24.0-room.6 write it, an unversioned record at schema 20, and an identity the 0.24.0-room.6 bundle created, each read back with the same public key. The database worker answers only the identity calls and `deleteDB`. Nothing wrote the X25519 identity any more, so restore and `purgeIdentity()` no longer delete it.
- **`p2party/session` no longer exports** `deriveNamedRoom`, `normalizeNamedRoomName`, `generateNamedRoomName`, `createNamedRoom` or `generateNamedRoomPin`. `src/namedRoom.ts` is deleted; the words-and-PIN door keeps its derivation, byte for byte, in `src/oneRoomKeys.ts`.
- **`GroupHandoff` and `SeatHandoff` lose `namedRoom`.** An app that saves a room for reload stops writing the field.
- **The rest of signaling protocol 7:** `SIGNALING_PROTOCOL_VERSION`, `src/utils/protocolVersion.ts`, and `src/utils/signalingAuth.ts` with its three challenge checks (`parseTurnCredentials` moved into `src/utils/relayIssuer.ts`, its only user). `src/utils/interfaces.ts` keeps `TurnCredentials` and loses the 25 protocol-7 WebSocket message types. 53 constants nothing read are deleted from `src/utils/constants.ts`.
- **Deleted with the database worker's old stores:** `src/api/webrtc/{interfaces,messageRoute,pathUpgrade,peerSocketGeneration}.ts`, `src/handlers/{coverRuntime,coverScheduler,coverTimerWorker,peerRosterDelta,ratchetGate}.ts`, `src/reducers/roomSlice.ts`, `src/db/{outboxStore,outboxTypes}.ts`, `src/cryptography/{coverCell,namedPrekeys}.ts` (`groupEnvelopes.ts` keeps the prekey KEM type as `PrekeyKem`) and `src/utils/{channelLabel,debug,formatValidation,identityRole,roomConnectionObservation,signalingBounds}.ts`: 23 source modules and 18 test files in this step. The session's chunk sealer and the WASM opener still carry the tag-8 first-cell path; nothing sends it, and removing it waits for a WASM rebuild.
- **What only the removed code used:** the transfer registry of `src/handlers/transferAbort.ts` (the relay issuer waits for a grant's return inline), the message-identifier errors `InvalidMessageHashError`, `InvalidTransferIdError` and `MissingMessageIdentifierError`, the named room policy (`RoomPolicyV2`, `DEFAULT_ROOM_POLICY_V2`, `hashRoomPolicyV3`, `NAMED_MESSAGE_SUITE`), `isSigningKeyPairHex`, `defaultSigningSuite`, `generateAccountSigningIdentity`, `onSelectedIcePair`, `formatSize`, `getMessageCategory`, `getFileExtension`, and `src/utils/correlationId.ts`: relay requests take the browser's native `crypto.randomUUID()`.
- **No runtime dependencies.** `@reduxjs/toolkit` is dropped from `package.json`, the lockfile, both tsconfigs, the rollup externals and `THIRD_PARTY_NOTICES.md`.
- **Deleted examples and harnesses:** `examples/browser-mesh`, and the named-room browser harnesses `docs/e2e/appstack`, `docs/e2e/desync` and `docs/e2e/cover-timers` with `tests/e2e`, and the cover half of `docs/e2e/webrtc-e2e`. Their recorded results stay in the history.
- **Docs.** `docs/getting-started.md` is now the guide to the entry points, identity and purge; the README, `SECURITY.md`, `ROADMAP.md`, `docs/references.md`, `docs/protocol-v4-security.md` and `docs/e2e/README.md` lose their named-room sections. `docs/wire-format.md` loses the frames only named rooms sent (tags 3, 4, 6, 8 and 9); `docs/getting-started.md` and the README describe the identity-only database and the purge. The README now opens by saying what the SDK is: the identity (`p2party`), `p2party/room` and `p2party/session`. `docs/protocol-v4-security.md` describes protocol 4 as `p2party/session` and the rooms' links use it, and points to `docs/one-room.md` for what each party of a room learns; its mesh sections (durable resume, scheduled cover, signaling v5 rosters, `purgeRoom`) are gone. Historical design records that name removed calls carry a note saying so.

### Changes verified in 0.24.0-room.6

A reload keeps its seat, and the wording, links and lookup rules the site asked for. **Invitation, storage and API break** against 0.24.0-room.5: room links begin `p2party-group-blind-v5.` and reload handoffs live under `p2party.groupReload.v4`, so links and handoffs of earlier releases are retired; `isRetiredRollingInvite` is gone. Needs p2party-server 0.13.0 with relay addresses in its descriptor (`fix/door-review-server`, 8452386 or later): descriptors name signaling protocol 8.

- **A reload no longer loses its seat.** A member that reloaded in a room of three or more was sometimes told "The room couldn't restore your place." When its links dropped, the coordinator began linking to it again through another member (`repair`); that link could not finish while the page was away, and while it was pending the coordinator refused the member's own return by the room's link, because a reply naming a member whose link is being set up is refused (the protection of 0.24.0-room.5, M1). The return now runs its own link beside the pending one and takes the member's place only once its handshake has proven the member's key (`DynamicGroupLink` `proven`); the pending link then ends. A reply in someone else's name never proves the key and leaves the pending link alone, and every other reply that names a member with a link is still refused. A coordinator that reloaded in a room of two waited for the other member forever: each tried to come back through the room's link and nobody served it. A restored member whose head the others alone could not have changed (they are no majority) no longer checks it with them (`checkingReturnHead` is not set), and such a coordinator stays the coordinator and answers the other's return. Test: `tests/browser/roomReload.browser.mjs`, a plain member and the coordinator reloading right after joining, after a message and while someone arrives, in rooms of two, three and five; every page holds the reloaded member in one seat and its message reaches everyone. Before the fix it lost the seat in rooms of two (the coordinator) and of three and five (a member); after it, 36 runs in a row over rooms of two and three kept every seat.
- **Retired links and handoffs are recognised in one place.** `isRetiredRoomLink(text)` is true for any earlier room link, fragment or code (peer-hosted rooms before version 6, room links `p2party-group-blind-v1.` to `v4.`, and the words-and-PIN rooms' `#v5.`, `#local.`, `#name=` and `#name-v3=` fragments, which bare text never matches) on any page of the room's origin; `forgetRetiredHandoffs()` removes `p2party.groupReload.v1` to `v3` and `p2party.roomReload.v1` from the tab and says whether there was one. The routers no longer accept retired prefixes. Tests: known-answer cases in `tests/room/rollingGroupInvite.test.ts`.
- **Plain words only.** No phrase the SDK hands a page names a door, a coordinator, an operator, STUN or TURN: `connectionProblemWords` was reworded ("Nobody who can let you in is online now.", "Someone else is using these words or this link right now.", "The words for this room changed, or this link is out of date."), and the steps' own wording moved into one table beside it, `roomStepWords`, which `DoorKnockEnded` and the entry steps use. `DoorSuiteUnknown` is a `door-suite` problem. Test: `tests/room/connectionProblems.test.ts` checks every phrase, and that no module words a step itself.
- **`peerInviteFragment(text, path?)`** and `privateGroupInviteFragment(text, path?)` read a link opened on the origin's root or on `path`, the page an application opens rooms on (for example `"/r/"`); a path that is not absolute on the room's origin throws `TypeError`.
- **What arrived of a file survives its room's close.** `FileReceiver.flush()` was never called. The room's `close()` now calls it, so the received part of a file is committed and its writable closed when a room closes and the page stays. Test: `roomFiles.browser.mjs` (`closed`).
- **Relay addresses from the directory (M3).** A relay role names one to four public addresses (`roles.relay.addresses`: IPv4 dotted decimal, IPv6 lower-case RFC 5952, no brackets, zone or IPv4-mapped form, no duplicates), validated by `relayAddresses` (exported from `p2party/session`) with the server's rules; a descriptor without them is refused. The relay check of a link that may not use a relay counts them with the grants' addresses. Descriptors are checked against `DOOR_PROTOCOL_VERSION` (8, exported from `p2party/session`): 0.24.0-room.5 checked them against protocol 7 and knew no `addresses`, so it refused every descriptor the server serves. Tests: `tests/directory.test.ts`, with the server's own fixture and two descriptors as the server serves them, byte for byte with their signatures (`tests/fixtures/served-descriptor-signaling.json` and `-validator.json`: p2party-server 8452386 started as production's signaling host and as its first introduction store), read through `loadDirectory`; 0.24.0-room.5 refuses both.
- **Who reached the link's operator keeps its lookup servers (D26).** An operator is one key in the signed directory: every origin it lists under that key counts as serving the door once one does, and as contacted once this browser reached one. The coordinator serving the room's link at the operator's stores, and a guest whose introduction ran there, now count as having contacted it (as a guest the link's door admitted already did), and keep its STUN; a member that came through a member, or back through the members, keeps it out. Tests: `tests/room/doorAnnouncements.test.ts` and `tests/browser/roomLookup.browser.mjs`, with a directory that lists the operator at one origin and one that lists each role at its own.
- **The relay check closes a direct link on one network (measured, open).** `tests/browser/roomMdns.browser.mjs` runs a room of two in Chromium as shipped, which names its local addresses by mDNS name. The member's checks reach the coordinator before the coordinator has the member's candidates, so the coordinator's selected remote is peer-reflexive, and Chromium shows no address for it: the peer-reflexive rule of the relay check (M3) cannot tell this peer from one behind an operator's relay, and closes the link as soon as it is up. In 4 runs of 4 (both ends resolving the other's names, or only the member) the admission failed with "The new membership was not confirmed". Any exception the browser could check (an mDNS name the peer named, a private address) is one a peer behind a relay can claim too, so the rule is unchanged here; how it should treat this case is the room's decision. The harness gained `mdns`, with names resolved per page.
- **Where a reload during a join by words spends its time (measured, unchanged).** `tests/browser/roomWordsReload.browser.mjs` repeats the site's case: everything the arrival's first room link brings arrives 4 s late, and the page reloads as it knocks, once its room opened, or once it answered the room's offer. A join by words then takes 28.4 s with or without a reload: the arrival waits on about seven of the room's messages in turn (20 s of them in the link's handshake before the room adds it). A reload after the arrival answered but before its link was up adds 15 s: the room admits one arrival at a time, and the gone page's link holds that admission until the browser declares the connection failed; the door session's end does not cut it short, because the link, not the carrier, decides an admission. The harness gained the site's `hold` and a words join's reload handoff.

### Changes verified in 0.24.0-room.5

Fixes for the SDK findings of the second security review of the doors (6 December 2026). **API and wire break** against 0.24.0-room.4: only the coordinator turns the door on (`setDoor(true)` throws for anyone else, and verifiers refuse a door change that names another member), and `door-request` carries only `rotate` or `off`. Needs p2party-server 0.13.0 (`fix/door-review-server`), whose grant and holder fixes are the server half of M3 and M4.

- **A forged reply cannot displace a returning member's link (M1).** A reply that names a member whose link the coordinator is setting up again is refused before anything is touched; it used to replace that link before the handshake proved the key, and, repeated, keep that member away. Test: `roomSeats.browser.mjs` (`pending`).
- **A file chunk cannot make a recipient reserve its whole offset (M2).** A recipient refuses a chunk at or past the first chunk it lacks plus two windows (16 chunks), before decrypting it, and the sender never sends further ahead; it acknowledges at once when a chunk fills a gap. An incomplete received file not written to for 24 hours is deleted at start. A resumed OPFS file is opened with `keepExistingData` only when something was committed and is cut back to the chunks its saved record holds. The sender no longer seals a fresh key for a recipient that already signed. Before: one chunk grew an OPFS file to 1 GiB. Tests: `roomFilesReview.test.ts`, `roomFiles.browser.mjs` (new).
- **A link that may not use a relay runs through none (M3, SDK half).** It checks its selected pair when it is up and from time to time after; a relayed candidate at either end, or a remote address that is an operator's relay address from a grant or the signed directory (a peer-reflexive address, which candidate filtering cannot stop), closes it, and the room links again or routes through the coordinator. Addresses compare in one form (`canonicalIp`: IPv6 as the URL standard writes it, IPv4-mapped as IPv4); a relay named by a host name gives no address. Each rule alone closes the link: a relayed candidate, a known relay address whatever type the peer claimed for it, or a peer-reflexive remote the peer never named. Not closed yet: an entrant that names its allocation's address as a host candidate, at an operator whose relay addresses are not published; the server's per-grant peer scoping is the backstop. [The limit](docs/one-room.md#r1-for-every-member-and-every-link) `throughRelay` and `canonicalIp` are in `p2party/session`; `DynamicGroupLink.relayed(relayAddresses)`, `relayAllowed`, `ended` and `VolunteerLink.signalled` are new. [R1](docs/one-room.md#r1-for-every-member-and-every-link)
- **One door kept busy turns no other door's guests away (M4, SDK half).** Door admissions run one at a time from a queue of two per door, taken in turn (`AdmissionLanes`): the typed door the coordinator holds, each forwarding holder, the link's door. An admission offered a link that ends before the room accepted its answer throws `DoorUnanswered`; it counts against the typed door's refusal window (`DoorRefusals.charge()`) and turns the forwarding holder away for a minute, however it ended. A link's door keeps no refusal window, only the bound of two knocks in flight (`DoorKeeperHost.refusals`). [Limits](docs/one-room.md#limits)
- **Newcomers learn who holds the door (L4).** The holder and the coordinator tell a member who it is once its seat is certified; an announcement that reached it while it was arriving is kept and read then, if it came from that holder or the coordinator for a holder the view names, eight at most (`PendingHeld`). Test: `roomDoor.browser.mjs`.
- **R1 for the link's door needs no option (L5).** Every member that knows the invitation keeps the origin it names for its introductions out of its lookup servers (`linkDoorOrigin`), with or without `door`. Test: `roomLinkDoor.browser.mjs` (`withoutDoor`).
- **Only the coordinator turns the door on, and holds it (L6).** Any member may turn it off. A stale or squatted door is turned on again by the coordinator when it is one of the door's holders, and closed otherwise. Sites show the switch only when `state.coordinator === room.contact.identity`.
- **A door addition leaves a one-use link to its arriving guest (L7).**
- **The relay grant waits for the holder's acceptance.** An arrival that asks for its operator's relay before the holder's acceptance reached the server gets `invalid_account`; it now asks again after 0.2, 0.4, 0.8 and 1.6 s. Any other refusal, `relay_busy` included, leaves the attempt direct and is reported as the new entry step `direct`. The docs describe the server's grant rules of 0.13.0: per source, holders only with an accepted knock open, arrivals only while their socket stays open, revoked when it closes.
- **Tests (L8).** A known-answer vector for the typed door's keys computed with Node's own Argon2id and HKDF; tests that kill the offer-digest, hello-binding, stall-penalty, charge and `DoorUnanswered` mutants (`sealedLane` is exported for the one that plays a lying coordinator); the R2 check covers every member but the coordinator. The envelope test that failed under load pins its clock.

### Changes verified in 0.24.0-room.4

**Wire, storage, invitation and API breaks** against 0.24.0-room.3: membership records are version 6, so rooms, saved rooms and links made before this release are retired (`p2party-private-group-v5.` and `p2party-group-blind-v3.` links show the retired notice).

- **A head commits to the room's state.** Every proposed change records the SHA-512 digest of the room it makes (`state`): members with their connection certificates, the coordinator, paused seats, the invitation, the door record, retired identities and the message policy. The head is the digest of the change and of that state. Members compute the state themselves before they vote and whenever they apply a certificate, and refuse a change that records another. [Encoding](docs/wire-format.md#room-membership-records)
  - **A successor's proof starts at the link's head.** It carries the state at the head a link names, which must hash to what that head commits to, and only the changes after it; a returning member's proof still starts at the view it stored. When the proof is too large with every member's freshness signature it carries the newest that make a quorum. Measured (`scripts/measure-successor-proof.ts`): after a link was made, an Ed25519 room of 2, 4, 8 or 16 members fits 530, 351, 261 or 172 further changes; ML-DSA-65 rooms 35, 7 and 3, and a room of sixteen none (209 KB against 160 KiB); SLH-DSA-SHA2-192s a room of two 5, larger rooms none. Before, an ML-DSA-65 room of four fitted three changes counted from its founding and a room of eight none. [Table and what is left](docs/one-room.md#who-admits-the-arrival)
  - **API.** `rollingHandoff`, `rollingDeparture` and `rollingInvitation` return promises, as `rollingDoor` and `proveRollingJoin` did. `packSuccessorProof(chain, fresh, { head, stored, quorum? })` takes the head a proof starts at. New: `rollingStateDigest`, `rollingStartAt`, `verifyRollingStart`, `rollingChangeId`, `rollingHead`, `RollingChange`, `RollingStart`, `verifyHeadFreshness`, `doorAttested`; `p2party/room` now exports the freshness module it documented.
  - Members sign that their head is current while the room has any door to attest for: the typed door while it is current, or a certified invitation link.
- **A join that breaks at the last step returns to its own seat.** A room cannot know that a guest received its admission, so a link that dropped after the coordinator added the guest and before the guest learned it left a seat behind: in a room of two that seat kept the room from retiring it or admitting anyone, and a retry under a fresh identity always failed. Now:
  - **Added, then seated.** An `add` makes a newcomer an arriving seat (`view.arriving`): it votes on nothing, counts toward no quorum and receives no messages. Once it has installed its admission it signs the head that names it (`proveRollingSeat`, purpose `take-seat`) and the coordinator certifies that as a `seat` change, which makes it a member. A paused member's return is still an `add` straight to its seat. A seat nobody took is retired by an ordinary certified `remove` that needs no disconnect evidence and no Leave vote, after `seatWaitMs` (default the 15-minute reload window); its identity and certificate may never return. A seat that was taken keeps the owner's rule: an involuntary disconnect pauses it.
  - **Every attempt is the same identity.** `JoinSeat` (`memorySeat()`, or a `GroupReload`, which now has `own()`) gives each attempt of one entry the same identity and connection certificate: `enterThroughDoor` knocks again with it, `joinByLink` retries with it, and a page's "Try again" and a reload (`SeatHandoff`, saved with `vault.handoff({ joining })`) pass it to `createDynamicGroup({ restored })`, whose `restored.state` is now optional.
  - **The coordinator gives a returning identity its seat.** An answer from an identity that already holds a seat, taken or not, and is not online is that member coming back knowing nothing: the coordinator sends the certified history with no grant (`welcome` without `grant`), the guest verifies it from the anchor and must find its own seat at the head (`DoorCoordinatorUnproven` otherwise), and takes the seat if it was only added. A coordinator that cannot add anyone still answers its link and its door for such a guest.
  - **A one-use link stays certified until its guest takes its seat** (`invitationGuest` in the room state), so that guest can come back by it; it admits nobody else meanwhile, and it is spent when the seat is taken or retired.
  - The room state that every change commits to now also holds the arriving seats and the one-use link's guest: 18 fields. [Encoding](docs/wire-format.md#room-membership-records)
  - Tests: `tests/browser/roomSeats.browser.mjs` cuts the link at the guest's `add`, at its seat proof and at its `seat`, in rooms of two and three, through an introduction and through the typed door: every case ends with one admission, one seat and messages flowing, the door cases with no call from the page; a seat nobody took keeps no third person out of a room of two and is retired after its wait.
- **Every invitation link has a door: the automatic fallback into the same room.** While a room's invitation link is live, its coordinator holds a protocol-8 door at the signal role of the operator that runs that link's introductions, found in the signed directory by operator key. Nothing is typed or switched on. Its locator, session secret and door key come from the link's 256-bit secret by HKDF-SHA-512 with the salt `p2party/link-door/v1` (no Argon2id), so anyone with the link, and nobody else, can find it. `joinByLink(options)` is the one entry for "join by link": it starts the private introduction through the stores, tries the link's door as well after `privateMs` (`LINK_PRIVATE_MS`, 6 s) or at once if the introduction fails, keeps whichever admits first, and reports `path: "introduction" | "link-door"` and every step. The same identity on both ways makes one seat at most; the door drops an introduction that has not been answered (`abandonInvite()`) and leaves one the room is certifying to finish. The arrival is checked by the same `verifyAdmissionHead`: the head must descend from the link's anchor, certify the link's ticket (`LinkTooOld` otherwise) and be signed current by half its members; a holder that presents another record than the link's is a squat. The typed words-and-PIN door stays separate and off by default. [Design](docs/one-room.md#the-door-of-an-invitation-link)
  - Measured in Chromium through p2party-server on loopback (`tests/browser/roomLinkDoor.browser.mjs`): with the stores blocked, Join to certified through the link's door takes 1.6 s on desktop and 1.7 s with 4x CPU throttling, of which 1.5 s is the introduction failing; with stores that never answer, 6.1 s.
  - R1: a guest that tried the introduction or the door has contacted that operator (`enteredThrough(origin)`), and members that know the link keep its door's operator out of their lookup servers as for any door.
  - New: `joinByLink`, `LINK_PRIVATE_MS`, `deriveLinkDoor`, `linkDoorInstances`, `LINK_DOOR_DOMAIN`, `memorySeat`, `newLinkCertificate`, `JoinSeat`, `DynamicGroup.abandonInvite()` and `enteredThrough()`, `DynamicGroupState.linkDoor`, `door.stale`, the door notice `link-squatted`. `enterThroughDoor` takes `{ link }` instead of `{ name, pin }`, and `seatFor`; its `group(invite, origin, keys, restored)` callback receives the identity to make the room with. `DoorKeeper` is one keeper for either door (`host.door()`).
- **A guest whose network blocks direct connections enters over its door operator's relay.** After a direct attempt through a door fails, the next attempt asks that operator for a grant over the accepted knock (`OperatorRelay`) and adds its TURN server to the one link negotiated through the door; that link takes relay candidates at both ends, since both the guest and the coordinator that holds the door reached that operator already. A member that entered privately never asks for a grant and never takes a relay candidate. The room keeps the grant and its socket only while the link's path runs through the relay (`state.operatorRelay`), and returns the grant and closes the socket when the path is direct, the link ends or the room closes. Not yet: renewal, and moving a relayed link to a direct path in place. `p2party/session` now also exports `readRelayGrant`, `relayElapsedMs`, `retryRelayReturn` and `selectedIcePair`, which the room reaches through it as it reaches every other session helper. `tests/browser/roomRelay.browser.mjs` runs it against p2party-server and a loopback coturn: certified over the relay at 23.0 s after one failed direct attempt, a text and a 64 KiB file both ways. [Design and the server change it needs](docs/one-room.md#the-relay-of-a-doors-operator-0240-room4)
- **A `doorOpen` that gets no answer.** A request on a door socket waits 8 s for its answer (`DOOR_REQUEST_MS`): a socket the server is closing may never send one, and a holder used to wait for it for ever. The holder asks the same instance again on a new socket after 1.5 s; after three silent opens in a row that instance counts as down and the door opens at the next rank.
- **One relay exchange for every signaling socket.** `createSignalingRelayIssuer(signaling)` (in `p2party/session`) no longer reads the redux store or assumes protocol 7: a socket describes itself (`RelaySignaling`: host, protocol, login, `send`, `sign`) and routes replies with `handleRelayReply`. The store's socket and a room's door socket (`DoorSignaling.relay()`, protocol 8, signed with the socket's login key) use it, so a door's holder and an accepted arrival can ask the operator for its capped relay grant. The room does not use it yet.
- `createRollingSigner` and the door key of a link import an Ed25519 seed through one helper (`ed25519PrivateKey`, PKCS#8 per RFC 8410); the connection certificate of every room link comes from `newLinkCertificate()`.
- A door record's key is read with the platform's base64url decoder (`Uint8Array.fromBase64`), like every other door byte field.

### Changes verified in 0.24.0-room.3

**Wire and API breaks** against 0.24.0-room.2: the door exchange, the room's `welcome` record and the door errors changed. Needs p2party-server with signaling protocol 8 on `/ws` (its cutover release).

- **One admission, several carriers.** The door no longer authenticates the room with a statement that lists its own members. It is a carrier: it proves knowledge of the secret, hands a typed-PIN arrival the room's invitation and carries the signalling of one link to the coordinator, the arrival's half sealed to the coordinator's prekey. The admission runs over that link with the code an invitation link uses (`verifyAdmissionHead`): the certified chain from the anchor, the coordinator, the door record at the head and its freshness. The chain travels over the link, so rooms with post-quantum identities and long histories admit through the door. [What each check proves](docs/one-room.md#who-admits-the-arrival)
  - Freshness (`door-fresh`) is a member's signature over `[anchor, head, epoch, door epoch, door current, member, at]`. An arrival counts it only from members of the head its verified chain reached. Members do not sign a head whose door is stale.
  - **Who an arrival answers.** The holder's hello (`p2party/door-hello/v4`) names the coordinator, with its connection certificate, the anchor and the head; an offer that names anything else is `DoorSquatted` before a description exists, and a holder passes on no offer but its own view's coordinator's. An arrival that knows its coordinator (a link's, or a returning member's stored one) answers another only after the room proved it inside the door session: the certified changes and members' freshness signatures, in pieces of 16,000 bytes, at most 160 KiB. Without a valid proof it sends nothing and ends with `LinkTooOld` ("This link is too old for this room. Ask for a new link."). The coordinator is followed through the verified view after every change.
  - A paused seat returns through the door (`enterThroughDoor({ seat: { identity, view } })`, `createInvite(…, "door")`): its grant names no door and a stale door does not keep it out. `DynamicGroup.view()` and `advance(certificates)` are new.
  - Removed: `readClaimedHead`, `verifyInvitationStatement`, `statementDigest`, `headOf`, `DoorHeadStatement`, `DoorSessionProof`, `verifyDoorAdmission`, `carryFields`, `carried`. New: `verifyAdmissionHead`, `verifyDoorFreshness`, `packSuccessorProof`, `verifySuccessorProof`, `doorRequest`, `sameMember`, `offerLink`, `answerLink`, `ControlLane`.
- **Trickle ICE on every link.** A description is sent at once and candidates follow it: at a door as sealed short records on an unpadded lane beside the session's cells (at most 64, with 34 records and 12 KiB kept free each way), in an introduction as messages, between members as `candidate` records through the member that carried the description. Only a code carried by hand waits for gathering (`handCarried`, on the same code). Through the door, Join to certified went from 8.8 s to 0.78 s in Chromium on one machine. `answerInvite` takes `{ door, handCarried }`; `DynamicGroup.trickle(inviteId, found)` is new.
- **The door's channel is sealed both ways.** After the arrival's capsule, every message between the arrival and the coordinator is a sealed record under per-direction keys (HKDF-SHA-512 from the capsule's secret, bound to the knock, the anchor and both ends) with its own counter, on the lane code a hop uses (`ControlLane`). Each end first confirms the offer's digest; a capsule is accepted once, and each end has one reader. A forwarding holder can read, alter, insert, reorder or replay nothing, and no longer learns the outcome (`forwardAdmission` ends when the coordinator closes its end). `sealedOffering` and `sealedAnswering` replace the one-way sealing.
- **Admission time.** `enterThroughDoor` hands the derived door keys to the arrival's room (`group(invite, origin, keys)`, to pass as `door.entered.keys`), which no longer derives them a second time. Join to certified through the door: 415 ms on a desktop and 1,615 ms with the page at a quarter of the processor (a stand-in for a phone), of which 318 ms and 1,378 ms are the words' key derivation; certification follows the link's opening by 15 to 40 ms; a 5 s address lookup on either side adds nothing (`tests/browser/roomAdmission.browser.mjs`).
- **No dead ends, no internal text.** Every failure a room shows is a stable code with plain wording in `connectionProblemWords`; `describeProblem(error)` maps any error to `{ problem, message, retry }`, and an error the room did not word (the phone's "blindRendezvousPrototype: two separately keyed stores must be reachable") becomes `introduction`, `slow` or `failed`. `onError` is `(text, problem)` and passes only such codes (**API break**: the cause's text is no longer appended). An entry through a door retries a failed admission with backoff (`onStep("retrying", wording)`) and closes the room a failed attempt made; only a final problem ends it at once. `DynamicGroupState.reconnecting` says a member has no live path yet.
- **One exchange for every door.** Introductions through stores and door sessions run the same `offerLink` and `answerLink` over an `IntroductionCarrier`; an introduction's messages are JSON now (`{invite}`, `{answer}`, `{ice}`, `{joined}`), and a join completes on its own verified admission whatever happens to the carrier after its answer. The hop's control lane is `ControlLane`, shared with the door session.
- **Door errors have stable codes.** `DoorAbsent`, `DoorPinRefused`, `DoorSquatted`, `DoorCoordinatorUnproven` and the new `DoorNotCurrent` and `LinkTooOld` are `IntroductionError`s with a `problem` code and the wording of `connectionProblemWords`.
- **Door sockets use `/ws`.** The server speaks protocol 8 on every socket; the `?protocol=8` query is gone.

### Changes verified in 0.24.0-room.2

Fixes for the independent security review of the words-and-PIN door (5 December 2026). **Wire, storage and API breaks** against 0.24.0-room.1: the door exchange, invitation links and the room checkpoint changed, and `createOneRoomDoor` takes no name. [What changed and why](docs/one-room.md#after-the-door-review-0240-room2)

- **Squats.** A `doorReplaced` under any key but the room's certified one is a squat at once, and so is a door taken under the certified key that no eligible holder announced after a replacement nobody asked for; the holder stands aside and the room rotates its words. A holder looks for squatters at the other top-three ranks. An arrival never falls past a rank that answers, asks a busy one again with backoff, and stops with `DoorSquatted` when two ranks answer.
- **Rotation.** A member that leaves for good while the door is on makes its words stale (`RollingView.doorStale`): no grant through it, and an eligible holder turns it on again with new words and a new key, or the coordinator closes it.
- **Who admits an arrival.** The coordinator's invitation carries its certified chain and a recent attestation of its head by at least half of that head's members (`door-fresh`). The arrival verifies both before it makes a description (`DoorCoordinatorUnproven`, `DoorHistoryTooLong`). The arrival asks first and the hello travels with the invitation.
- **R1.** Every ICE configuration passes the room's filter (`DynamicGroup.filterLookup`), including recovery, returns and introductions. Only directory-verified origins are excluded, with their hosts kept in the checkpoint. Late members get every verified `door-held` from the coordinator, invitations name the operators that served the door, and `door-held` counts only at a directory origin. IPv6 STUN hosts parse.
- **R2.** A member with `allowDirect: false` coordinates only when no member that allows direct links is online, and then admits nobody new and closes the door.
- **Door words** are always generated (66 bits). The locator is an offline verifier for them to operators; Argon2id stays at 64 MiB and two passes after measurement (289–303 ms in Chromium, 1.25–1.28 s at 4× CPU throttling).
- **Files.** Keyed by author and file id; manifests above 64 GiB refused; at most 16 files in flight, two per author; the stored copy is deleted once the `onFile` promise for the complete file settles, a room's directory is cleaned at startup and removed when it retires the membership; one OPFS writable per file (56.6 MiB in 0.39 s instead of 39.9 s); a linear have-list.
- **Limits.** In-band door sessions carry at most 64 records and 1 MiB; four door admissions queue; a sealed answer must come within 20 s, and a stalling holder waits a minute.
- **Startup.** The crypto policy's signing suites apply after every `configureRoom`; a failed start of the envelope session is reported and retried.
- **One content layer.** The shared-body sealing helpers are removed; `GroupEnvelopeSession` seals for one recipient only.
- The browser door test uses STUN from two operators and fails if a private member sends the door's operator one request; R2 checks every description and candidate a PIN entrant applies.

### Changes verified in 0.24.0-room.1

- **The words-and-PIN door (one room, stage 4).** A room's members may open a door that people enter by typing two words and a PIN. One member holds it on a signaling server that speaks protocol 8; the server keeps that member's socket and never the member list. [Room API](docs/room-api.md#the-words-and-pin-door) · [Design and wire](docs/one-room.md)
  - `p2party/session`: `deriveOneRoomDoor` and `createOneRoomDoor` derive the door's PIN key, locator and locator commitment from the words (domain `p2party/one-room/v1`); the locator depends on the PIN, so a wrong PIN finds no door. `pickForRoom` ranks a signed directory's signal instances for a room by rendezvous hashing over SHA-512.
  - `p2party/room`: `createDynamicGroup({ door })` opens the door at Create or later with `setDoor`, holds it among the members that may (`DoorKeeper`), and admits arrivals as coordinator or forwards them in-band; `enterThroughDoor` knocks at the top three instances, runs the CPace + 3DH + ML-KEM-1024 session through the server, seals its answer to the coordinator's one-time prekey and closes its socket once the certified chain shows its admission. The protocol-8 client is `DoorSignaling`.
  - The door is certified in the member list: a `door` proposal (state, epoch, suite, locator commitment, door key, opener). An open door carries its opener's signed consent, and a PIN entrant becomes a possible holder only with its own signed consent; a door grant names the door epoch and is refused while the door is off.
  - The holder's limit counts every unconfirmed attempt from before its handshake, at most 30 in five minutes and two at once. Holder announcements and handoffs are signed and accepted only from eligible holders.
  - R1: a member that did not enter through an operator keeps every operator that served the room's door out of its ICE servers for the life of the room, failing closed until the signed directory names their hosts. R2 is unchanged: a member that keeps to the coordinator is never linked to an arrival.
- **One reader per ciphertext.** A text is sealed for each recipient under that recipient's own content key, and a file under a per-recipient, per-file key, chunk by chunk. The author signs a file's manifest with a salted SHA-512 Merkle root over its plaintext chunks; every recipient checks each chunk against it, whoever delivered it, stores chunks by file id and index (in the origin-private file system when available) and resumes with only what it misses. Receipts are tokens of the recipient's own key, and a whole file gets a signed receipt over its root. A 1 MiB file to two recipients therefore costs its sender about two copies, 2,491,198 bytes, where the shared body cost 1,770,042; members re-sealing chunks for each other (a later swarm) would bring it near one copy.
- Room hops carry sealed content in full 65,490-byte cells and everything else as unpadded control records under a key the hop session exports; prekey records carry their signature as bytes and once. A short text costs 76,369 bytes per recipient in a room of three, down from 213,073; a member reached through the coordinator, 66,153 and 65,856 bytes on its two hops, down from 72,129 and 68,844.
- `P2PartySession.exportSecret`, `SESSION_CELL_PLAINTEXT_BYTES`, `GroupContentKey.receipt` and an advertisement target of one prekey are new in `p2party/session`.
- `p2party/room` came from the p2party.com website, and its modules are now Apache-2.0 like the rest of the SDK.

### Changes verified in 0.24.0-room.0

- New entry point `p2party/room`: the peer-hosted room, moved from the p2party.com website with its tests, unchanged in behaviour. It holds the certified rolling member list, seat pauses, per-recipient envelopes, recovery through members, the send window, invitation links, introductions through stores, operators and volunteers, address lookup and reload checkpoints. The application supplies the WASM bytes, the native ML-DSA and SLH-DSA signer, its algorithm policy, its invitation origin and its introduction service through `configureRoom`. [Room API](docs/room-api.md)
- The room ships one ES module per source file under `lib/room/`, and `package.json` marks them free of side effects, so a bundler splits the room like application code. It reaches the store-free session through `p2party/session`, which now also exports `isSigningProofHex`.

## 0.23.0

- **Wire break: update every member of a named room.** A named message's first cell, beside its prekey capsule, carries its own share of real bytes, and the cells after it carry the full share again: at 90% fill, 41,306 and 55,721 bytes instead of 45,895 in every cell. A 1 MiB file takes 20 cells instead of 23, and every cell, the first included, keeps a random start. Receivers learn the first and the uniform size from the transfer's chunks and place chunk i > 0 at first size + (i − 1) × uniform size. A 0.22 receiver refuses the second full cell of a 0.23 sender. Receive manifests move to version 2; an older one is rebuilt from its chunk records. [Wire format](docs/wire-format.md#named-per-message-prekeys)
- HQC-5 is about twenty times faster. The WASM build compiles `src/cryptography/hqc5_gf2x.c` instead of upstream's `src/ref/gf2x.c`: the same polynomial products, computed in constant time with whole-word integer multiplication instead of a bit-serial schoolbook. Under Bun on an Apple M2 Max a key pair takes 1.7 ms instead of 34.3 ms, an encapsulation 3.3 ms instead of 69.5 ms and a decapsulation 7.2 ms instead of 140.9 ms; in headless Chromium 159, 2.2, 4.3 and 8.9 ms instead of 64.1, 128.3 and 260.5 ms. The upstream source tree is unchanged under its pinned digest. The provenance records the replacement and its digest under `hqc.replacedFiles`, and tests hold it to the reference natively, in WASM and against upstream's known-answer values.
- Named prekeys and group envelopes encapsulate to a peer's prekey as soon as its advert arrives, so a send only derives its key and seals: about 0.2 ms instead of 3.6–5.5 ms under Bun. Wire bytes and key derivation are unchanged. Precomputed secrets are wiped when used, abandoned or replaced, on `dropPeer` and on destroy. A named edge holds at most one per advertised pair and a group instance at most 64, about 1 MiB.
- Browsers run HQC in a pool of up to min(4, cores − 1) workers instead of one, so decapsulations for different senders and rooms run in parallel; four senders' capsules open at 508 per second instead of 144 under Bun. Each worker receives the bytes the page already loaded, so `createGroupEnvelopes(scope, { wasmBinary })` still works offline.
- The rebuilt `libcrypto.wasm` has SRI `sha512-eS7LTwd7DqHT7EKmkHMrMlYw13U2ul8kC+MsMHa71QzRIrspKBvE0XE1PnsMvx0zWMu8ESxT6hZYZv1IOBPSIQ==`.

## 0.22.0

- **Wire break: update every member of a named room.** A named message no longer waits for a confirmed offer, advance and confirmation with each recipient. Each member advertises a small pool of single-use ML-KEM-1024 + HQC-5 v5.1.0 prekeys to each authenticated peer: two on a path through a TURN relay, seven on a direct path, refilled at half. The sender encapsulates to an unused prekey and carries both ciphertexts in the message's first cell, frame type 8, where the staged plaintext had zero padding. A message waits only when the pool is empty. The receiver erases a prekey once the first cell under it authenticates and verifies. Adverts, abandons and recovery starts use frame type 9; type 7 is retired. Named-room handshake flights use tags 0x11–0x13 and bind the mechanism into the transcript, so a 0.21 peer fails with the policy-mismatch status. Room invitations and their signed message suite are unchanged. [Wire format](docs/wire-format.md#named-per-message-prekeys)
- A short message costs one 65,490-byte cell plus about 8.8 KB of advert instead of three 16,413-byte exchange controls. Every cell of a named message holds the same number of real bytes, so receivers keep their uniform file layout: at 90% fill that is 45,895 bytes, the first cell's capacity beside its capsule, instead of 55,721. A 1 MiB file takes 23 cells instead of 19.
- After fresh authentication, a message whose first cell the recipient already acknowledged resumes under a new prekey with a recovery start and only its missing cells. It keeps its message ID and receipts.
- A reservation whose capsule never left is abandoned, and a recovery start goes out only before a cell. A receiver releases an opened capsule that no cell consumes, opens one capsule per prekey and bounds refills a peer can trigger by abandoning. A sender whose pool stays empty reports how far it got, and the receiver re-sends a lost advert.
- The WASM receive path restores the first cell's capsule padding before proving its Merkle leaf. The rebuilt `libcrypto.wasm` has SRI `sha512-CVeUFFEcE5ojVcrAXVmleRvoROUqRVpuGWzs9Dro6fFBzze24Qx+A7dpdzIqAVzzlKyv/GAyjwzdGLV9cMQuXw==`.
- Store-free sessions keep the confirmed message channel and its file envelopes.
- `p2party/session` exports end-to-end envelopes for peer-hosted groups: `createGroupEnvelopes`, `GROUP_ENVELOPE_SUITE` (`x25519-mlkem1024-hqc5-v510-envelope-v1`) and `GroupEnvelopeUnknownKey`. Each member advertises signed batches of single-use X25519 + ML-KEM-1024 + HQC-5 prekeys to each other member. A sender wraps one content key per message for each recipient under a fresh prekey, so a forwarding coordinator that is not a recipient cannot read it. [Group envelopes](docs/session-api.md#end-to-end-group-envelopes)

## 0.21.1

- A browser retiring a hosted relay grant retries temporary operator or network failures through the remaining grant lifetime. Replacing the peer connection or closing the room leaves the return bound to the original operator.

## 0.21.0 (unpublished candidate)

- Named rooms use signaling protocol 7, policy version 2 and `v5.` links and 24-word invitations. Both the room locator and spoken-name derivation have new domains. Old named rooms and pending transfers stay outside this epoch. Two updated devices entering the same name and PIN join the same new room.
- Every named message or file spends a distinct confirmed ML-KEM-1024 + HQC-5 v5.1.0 exchange per logical recipient. The SDK prepares the next exchange in the background. Store-free sessions expose the same channel, authenticated control types and streaming file envelopes. The combined protocol awaits independent review. [Protocol and local measurements](docs/session-api.md#confirmed-messages-and-room-controls)
- Named rooms can obtain a short TURN grant from the signed HTTPS relay role of their signaling operator after direct ICE fails. The issuing role can release the slot after authenticated direct delivery. Files exceeding 1 MiB wait for a direct path and resume automatically for the affected recipient. Applications can observe explicit retry results through `observePendingMessageResults`.
- Retried named-room cells keep their original authenticated bytes on the same session, including after an outbox retry. The browser erases the in-memory key on confirmed delivery, cancellation, expiry or session retirement. Fresh authentication with the same recipient keeps the logical message and its durable receipts and re-encrypts the missing chunks. A scheduled receipt request occupies an existing cover slot.
- ICE repairs keep the original SDP offerer so Chromium and Firefox preserve their existing DTLS roles. The peers check for transfer progress on both sides before scheduling a direct retry. An idle stream can hold the retry for at most 30 seconds. On a capped relay, a per-message stream that fails to open in 30 seconds can reopen once on the same authenticated session. Larger queued files wait for direct delivery before opening a stream. Closing a superseded connection returns its unused grant, including a reservation that completed during cancellation.
- `suggestRoomWords(prefix, limit?)` in `p2party/room-words` provides local suggestions from the protocol’s wordlist.

## 0.20.0

- Named rooms use signaling protocol 6. Blind room links use `v4.`; their room crypto and pair-bootstrap suite IDs are both 2. A new blind store advertises `prototype-v2` and signs checkpoint version 2. Existing profiles, invitation policy and protocol-5 rooms require replacement.
- Blind store commitments, pair routing tags and other 32-byte protocol fields use the first 32 bytes of native SHA-512 or HMAC-SHA-512. Blind key derivation and HPKE KDF 0x0003 use HKDF-SHA-512 with a full-width 64-byte pseudorandom key. The operator’s epoch transition commits to the full 64-byte SHA-512 digest of its previously signed public checkpoint.

- Re-entering the same name and four words on two upgraded devices opens the same new room. The optional fifth check word also changes. Supplying the same raw SDK capability addresses a new signaling room.
- Existing browser rooms, message history and received files stay outside the new room stores. Old pending sends expire at upgrade. Global contact records and the account wrapping key stay available. The SDK's full local-data wipe includes both epochs.

## 0.19.0

- Compact room links and 24-word room invitations carry the `v3.` marker. The invitation checksum and the room policy digest use native SHA-512. Replace retired v1 links and unmarked words with a fresh room invitation. Use `hashRoomPolicyV2` for the 64-byte policy digest.
- ML-DSA and SLH-DSA contact IDs contain the suite byte and the full SHA-512 commitment to the signing key. Restoring a saved seed reproduces the signing key and yields its new 130-character ID. The retired 66-character ID cannot log in or claim an existing account. Ed25519 public keys retain their 64-character representation.
- Both endpoints must use the new handshake transcript. The contact policy uses SHA-512. The 32-byte recovery binding uses the first 32 bytes of a domain-separated SHA-512 digest.

## 0.18.6

- The session API verifies signed server directories from the HTTPS origins selected for an invitation. Introduction selection prefers distinct operator signing keys.
- The SDK uses native SHA-512 for WASM integrity, release provenance and CDN metadata. The provenance schema is version 2.

## 0.18.5

- Named rooms can opt into a direct-first relay with `hostedRelay`. A failed direct ICE attempt can request a short grant on the authenticated signaling socket. When the browsers try direct ICE again, the existing relay remains available for messages and small files. Both browsers confirm delivery on the selected direct path before returning their grants.
- The standalone session entry exports a native SHA-512 admission puzzle solver and a grant client for the store that issued an introduction seat. Scheduled-cover rooms use direct ICE.

## 0.18.4

- The ICE observer recognizes global IPv6 candidates when the browser surrounds the address with brackets. Chromium 159 exposed that form on an isolated dual-stack link. The connection report records only the boolean.

## 0.18.3

- Named rooms and blind introductions now read the selected ICE pair from the handshake’s existing browser statistics. Sampling on the earlier ICE event in 0.18.2 delayed authentication and caused refresh failures in two Chromium profiles on one Mac. The standalone observer returns a function for applications to call once their session is authenticated.

## 0.18.2

- Browsers can count store response bytes, finalized discovery windows and missed windows during a booked introduction. Two stores serving the same window count once. The clock sample reports the store’s estimated offset from the device and the request round-trip time in milliseconds.
- Applications can observe ICE candidate counts, selected candidate types, authenticated sessions and the first verified message receipt in a named room. Observations stay on the device and the caller can stop observing by aborting its signal.

## 0.18.1

- Hosted introductions use the stores' clocks to schedule discovery during a booking. This release identifies the source already used by the website after 0.18.0. The clock-offset check used two browsers on one machine. The cause of the home Wi-Fi to mobile-data failure is still unknown. [Browser discovery timing](examples/browser-rendezvous/README.md)

## 0.18.0

- Named-room contacts can create and restore an Ed25519, ML-DSA-65 or SLH-DSA-SHA2-192s identity. The same choice authenticates the socket login and the live peer handshake. Save the signing algorithm together with the phrase and optional password.
- Standalone sessions accept mixed signing algorithms, bind the expected fingerprints and roles to the handshake, and verify a fresh proof before exposing the session. Applications can retire signing suites. A small `p2party/contact-verifier` entry exposes the proof verifier and routing metadata to server implementations. [Session API](docs/session-api.md#contact-signing-algorithms)

## 0.17.2

- Applications can select `directOnly: true` when connecting to a named room. This excludes TURN from caller settings, signaling responses and remote ICE candidates. A conflicting relay-only request fails before gathering addresses. The hosted blind-chat client also requires a direct WebRTC path.

## 0.17.1

- Expose the room file encoder and verified receiver from `p2party/session`. Applications can deliver files over their existing authenticated group connections without registering a named-room identity. The durable room sender uses the same encoder. [Session API](docs/session-api.md#files-over-an-existing-group-connection)

## Browser experiments

- Direct connection failures point to peer-to-peer network access. The browser rendezvous guide records which hybrid protects admission and compares native ML-KEM-768 and HQC-3. [Algorithms and timings](examples/browser-rendezvous/README.md#which-algorithms-protect-the-introduction)

- A browser can select an independently known contact inside a shared blind room. In a three-browser Chromium trial, two selected contacts exchanged authenticated messages while a third browser held the same invitation. [Selection, verification and timings](docs/e2e/blind-two-store/README.md#connecting-to-a-selected-contact-in-a-shared-room)

- A client can inspect the other eligible members of a blind room using its existing verified store scan. In a Chromium trial, a third member joined 15 seconds late and all three recognized their two contacts within 782 ms of that final start. [Browser test, scope and raw output format](docs/e2e/blind-two-store/README.md#three-members-discovering-one-another)

- An authenticated browser session can finish its timed store introduction and keep its encrypted WebRTC channel. In a local eight-browser run, four pairs continued chatting while a fifth used the freed seats. The original eight browsers made zero additional store requests. [Browser lifecycle](examples/browser-rendezvous/README.md#chat-with-another-person-using-your-stores)

- A compact store returns a verified checkpoint and five chunks in one read. A browser whose signed connection offer arrives after the store's cutoff can recover it in an earlier scheduled replication slot. A two-browser run with 84 ms of added round-trip latency reached verified messages in both directions. [Reproduction and browser measurements](examples/browser-rendezvous/README.md#late-offers-on-wide-area-links)

- Fix blind-chat pairing when the other person joins later. The browser can verify its direct connection through either standard WebRTC certificate interface. Staggered two-way exchanges passed in Chromium, Firefox and WebKit. [Browser SDK and verification](examples/browser-rendezvous/README.md)

- Discover a pair of compatible stores from their signed descriptors before creating a blind-chat invitation. Guests open the link and connect. [Browser chat and operator setup](examples/browser-rendezvous/README.md#chat-with-another-person-using-your-stores)

- Compact blind-chat stores use 89.8% fewer carrier bytes per scan. Oversized signed descriptions travel over the same fixed cover slots. Both peers verified application messages in 815–920 ms across four 145 ms local runs. [Results, fault tests and source](examples/browser-rendezvous/compact-profile.md)

- Two visitors can exchange encrypted text through their own HTTPS rendezvous stores. Each browser checks the selected store pair and the live connection certificate. [Browser chat and operator setup](examples/browser-rendezvous/README.md#chat-with-another-person-using-your-stores)

- Persist each opaque append once in SQLite. Forty appends took a median 42.2 ms of store CPU, down from 253.6 ms. [Durable-store and two-browser timings](examples/browser-rendezvous/fast-handoff.md#two-browsers-and-durable-stores)

- Add an opt-in 115 ms local discovery profile with early reads and fresh host ICE candidates. Both peers verified the connection in 654–731 ms across six foreground trials. [Measurements and two-browser results](examples/browser-rendezvous/fast-handoff.md)

- The browser lab verifies a signed two-store introduction in a median 11.565 s on one M2 Max, compared with 23.069 s on the four-second reference profile. Both profiles exchanged about 37.05 MB across the two local peers. The SDK study links the earlier research and its limitations. [Measurements and research history](examples/browser-rendezvous/README.md#what-the-browser-spent-on-discovery)

- Visitors can run the two-store blind rendezvous through signed peer discovery on one device. The lab uses the same client, store handler and cryptography as the two-browser harness. [Trial and source](examples/browser-rendezvous/README.md)

- The local two-store prototype supports an opt-in delivery profile that schedules identity and safety traffic 400 ms later. With an 800 ms chunk-read delay, verified two-way messages arrived about eight seconds sooner at each of three start phases in two successive experiments. With native reads, both profiles finished in the same delivery window. All 24 exchanges passed. [Measurements and configuration](docs/rendezvous-latency-2026-09/slot-order-study.md)

## [0.17.0] — 2026-11-30

Use `createNamedRoom` for every new room. This release removes the legacy creators `generateRoomInvite`, `generateRandomRoomUrl` and `generateRoomCapability` from the public SDK. The codecs still open existing invitation links and 24-word invitations. Guests with a new invitation enter the shared two-word name and four PIN words.

## [0.16.0] — 2026-11-30

Two devices can derive the same room from its two-word name and four randomly generated PIN words. A separate derived key authenticates the room handshake. The store-free entry supports derivation inside a browser worker. Existing link invitations and the encrypted message wire retain their encoding.

## [0.15.4] — 2026-11-30

A sender can require TURN for one message or file and bind it to the authenticated recipients present when they pressed Send. Initial delivery and durable retries use connections created with the browser's relay-only ICE policy. An older tab cannot acquire a restricted outbox record. The recipient continues using the existing encrypted message format.

## [0.15.3] — 2026-11-30

- Room message metadata now uses one native DataView per operation, and the SDK uses the runtime’s typed-array hex codec where available. It preserves the v4 peer wire bytes, including a UTF-8 name cut at byte 256. On an Apple M2 Max with Bun 1.4.5, median 16 KiB hex decoding fell from 551.14 to 2.55 microseconds. File metadata encoding fell from 0.52 to 0.25 microseconds. [Reproduce both measurements](scripts/bench-wire-codecs.ts)

## [0.15.2] — 2026-11-27

- Build the cryptography Wasm and browser glue with Emscripten 7.0.1.
- Update the release bundler to Rollup 4.68.9 and ESLint to 10.16.0. The SDK typechecks with TypeScript 7.0.2 and uses the TypeScript 6.0.3 compiler API for emitting declarations.
- Protocol v4 rooms use the existing signaling v5 service. The new SDK version has its own integrity-pinned CDN assets.

## [0.15.1] — 2026-11-27

- Browser peer ratchets now live only in memory. IndexedDB version 24 removes the obsolete ratchet store and preserves identity keys, room policy and message history. The standalone session API still supports explicit snapshot export and restore.

- Load stored room messages in one Redux dispatch and keep repeated reads idempotent. Internal signaling and WebRTC requests release their mutation state when they finish.
- Keep the contacts-only preference in the room database. Existing installations migrate the old preference and remove the invitation from the localStorage key. `connect` accepts `{ relayOnly: true }` to select TURN and suppress local host and server-reflexive candidates.
- Identity purge attempts an acknowledged departure from each room associated with the current key and signaling host. It reports the affected room IDs and whether the saved room list could be read before the deadline.

- Signaling recovery now retries only the failed member, retains a deferred
  request until fresh socket proof, rolls back unsent offers and stops automatic
  redials after six consecutive attempts for the same member. Healthy peer
  transports keep their connection during a signaling or credential refresh.
- Immediate transfers require an authenticated, channel-bound CANCEL to
  classify a remote cancellation. A bare channel close leaves partial data
  recoverable.
- The test runner now reports timers left running by a test file. Reverse and seeded file orders exercise cleanup with the same process and module cache.

- Published a guide to the separate, valueless P2Party Testnet 1. One funded unit was spent by ethers with ML-DSA-65 at height 2 and by viem with SLH-DSA-SHA2-192s at height 3. Both clients verified receipts, exact retries and historical balances. [Public guide and receipt query](docs/testnet-1.md#verify-the-first-public-transfers)

## [0.15.0] — 2026-11-27

### Release verification

- The tagged Linux CI archive has SHA-256
  `d2eb1fbc40a585da0144413a0da9bbf5b17a03536cd5f982e0c20d429078353b`.
  It matches the archive vendored by the website. All 2,440 SDK tests and the
  standalone encrypted-session and restore example passed. [CI record](https://github.com/p2party/p2party-js/actions/runs/45984544053)
- Two fresh Chromium pairs on the public web app verified persisted text
  and a byte-exact 32 KiB disk-backed file. The selected ICE candidates were
  host/server-reflexive on the direct path and relay/relay on the forced TURN
  path. The 16 MiB receive and 64 MiB interrupted-transfer checks ran locally. [Browser tests](docs/e2e/release-0.15.0.md)

### Breaking

- The npm package requires Node 26.13.1 or later. The release build uses
  Node 26.13.1, npm 12.2.3 and Bun 1.4.5.
- The SDK requires a protocol-5 signaling server, beginning with server 0.2.0.
  Deploy the server before clients. Peer handshakes and data cells keep protocol 4.
  The login URL, signed challenge, room join/leave and TURN username have changed.
- Address-book and blacklist lookups, removal and unblocking take the Ed25519
  public key. IndexedDB v23 migrates rows carrying a usable key. It also discards
  obsolete ratchet envelopes and PIN records keyed by server-assigned room ID
  when upgrading from their respective earlier schemas. Affected peers perform
  a fresh handshake. Existing messages with no authenticated sender key retain
  their history without gaining a contact or block action.
- Standalone sessions write snapshot format 5 and restore format 4. Replayed
  messages on retained chains are rejected with `SessionReplayError`.
- File deletion can reject with `StorageFailedError` if the browser retains a
  file. `cancelMessage` rejects missing identifiers and malformed transfer IDs
  with `MissingMessageIdentifierError` and `InvalidTransferIdError`.

### Cryptographic dependencies

- The SDK builds libsodium stable at `05de1ce8` and mlkem-native v2.1.0 with
  Emscripten 7.0.0. The ML-KEM ABI retains its portable deterministic entry points
  for all three parameter sets. FIPS 203 known-answer tests passed, as did
  byte-for-byte ML-KEM and Ed25519 comparisons against the prior candidate.

### Changes verified in 0.15.0-rc.1

- Blacklist and address-book entries follow the Ed25519 identity across server
  peer-ID changes. IndexedDB upgrades existing entries, and the SDK applies the
  local admission policy after the peer proves its key. Lookups, removal and
  unblocking now take the public key.
- The release workflow builds the cryptographic module with Emscripten 7.0.0.

### Changes verified in 0.15.0-rc.0

- The browser SDK requires signaling protocol 5. Upgrade the server first.
  The browser opens a keyless WebSocket URL, signs a challenge bound to the
  signaling host, and sends a SHA-512 room locator on join and leave. The
  server can still link a room to its members. Peer handshakes and message
  cells continue to use protocol 4.
- An explicit signaling version refusal rejects pending and subsequent joins
  to that endpoint with `SignalingVersionMismatchError`. Older servers that
  reject the WebSocket upgrade can surface only a browser connection error.
- Room and message deletion report files the browser could not remove.
  Interrupted cleanup can retry after a restart, including for transfers
  with only a receive lease left on disk.
- Receipt lookups read chunk indices without loading plaintext. The sender
  reuses its IndexedDB connection and yields between batches of Merkle work
  even when the browser clock has coarse resolution.

### Internal research

- An internal, flagged prototype of server-blind rendezvous over two stores,
  under `src/blindRendezvous/prototype/`. It is not exported from
  `src/index.ts`, nothing outside that directory imports it, its store process
  refuses to start without two environment flags, and every route path and media
  type it defines says `prototype-v0` — those bytes are not the specification's
  frozen route family and are not a proposal for it. `connect()` still rejects
  every rendezvous mode other than `legacy-signaling`.

  It exists to demonstrate a shape end to end: two headless browsers sharing only
  a 32-byte room capability, two store processes, no signaling server, presence
  and the four pair flights carried blind, a real WebRTC edge with DTLS verified
  on both sides, and the existing protocol-v4 session over it with messages
  byte-exact. It demonstrates that the pieces compose; it establishes no privacy
  or fault-tolerance property, and two store processes on one laptop are one
  fault domain. `docs/blind-rendezvous-two-store-prototype.md` describes what it
  is and, at length and first, what it does not claim.

## [0.14.10] — 2026-09-09

Protocol version remains 4; compatible signaling servers include `0.1.3` and
the hardened `0.1.4` release.

### Security

- Disable Redux DevTools integration in every browser build. Identity actions
  and state contain the signing secret and must not enter extension history.
  A production-mode regression verifies that an installed extension hook
  receives neither the store nor synthetic identity material.
- Update the development-only filesystem and glob dependencies to patched
  versions.
- Replace the general validation dependency with local UUID and hexadecimal
  format checks. Existing version, variant, case and prefix acceptance is
  preserved; fields with trailing line terminators now fail validation.

### Changed

- Remove `class-validator` and its phone-number/validation dependency tree.
- Replace the sequential task-runner dependency with npm script chaining.
  Keep `cross-env` for environment assignments across supported shells.
- Gzip new CDN WASM uploads, reducing the current artifact from 211,350 to
  91,616 transferred bytes while preserving its decoded bytes and SRI. Existing
  immutable objects keep their published representation.
- Include the missing public `LibCrypto` declaration and its module-scoped
  Emscripten types without requiring an ambient development dependency.
  Release packaging strictly checks both public entry points with ES2022/DOM
  libraries, including coexistence with upstream Emscripten types.
- Package only declarations reachable from the public entry points, removing
  172 unused declaration files while retaining all public types. This reduces
  the npm archive by about 131 KiB without changing JavaScript or WASM bytes.

## [0.14.9] — 2026-09-08

Protocol version remains 4. Room membership snapshots and targeted repair use
signaling server `0.1.3`; earlier servers keep their accepted-peer delta flow.

### Added

- A bounded IndexedDB sender outbox reuses staged chunks across sender reloads
  and interruptions longer than the current attempt's retry budget. It binds
  identity, room policy and original recipients; fenced leases prevent two
  tabs from owning a send. `listPendingMessages`, `resumePendingMessages` and
  `cancelPendingMessage` expose its state. Prepared sends expire after 24 hours;
  abandoned preparation expires after one hour. Storage limits and browser
  eviction still apply.
- Authenticated scheduled chunk receipts make retries skip acknowledged real
  chunks. One index-zero completion probe per attempt preserves liveness when
  the terminal receipt was lost. Live ACK membership is constant-time; scanning
  the staged index and the configured cover traffic remain linear.
- Immediate message channels advertise pause support and echo it after
  authentication. Explicit channel/root-bound CANCEL distinguishes a user
  cancellation from a failed attempt; legacy peers retain their close behavior.

### Fixed

- Sparse-PQ healing waits for pending real scheduled jobs and key-derivation
  reservations. An incoming committed epoch change retires obsolete producers
  and resumes their transfer under fresh keys on the same runtime.
- Scheduled completion supersedes its queued chunk acknowledgements, avoiding
  an extra reverse cycle and delivery timeouts at long cover cadences.
- Correlated membership snapshots survive individual edge teardown. Each
  missing member has an independent bounded repair budget; trailing redials
  and authentication-triggered outbox passes cannot lose the final event.
  PIN/policy failures remain terminal and repair preserves healthy mesh edges.
- Remote cancellation is recipient-scoped and durable. Atomic receive cleanup
  preserves completed files and local history even when a final chunk races
  with CANCEL or stale-partial collection. Channel cleanup retains concrete
  ownership across asynchronous work.

Verification and compatibility limits are recorded in
[the browser harness report](docs/e2e/README.md). Blind-rendezvous prototypes
remain excluded from the public runtime. This change does not publish or deploy.

## [0.14.8] — 2026-09-08

Protocol v4 remains unchanged. Socket replacement recovery uses the additive
socket-generation fields provided by signaling server `0.1.2`.

### Fixed

- **C4, signaling reconnect:** an unexpected socket close starts a bounded
  reconnect controller without requiring a browser focus event. The matching
  site change latches room admission and leaves reconnect backoff and permanent
  socket refusal to the SDK.
- **C1, replaced signaling sessions:** peer introductions carry a socket
  generation. A fresh peer connection with a changed generation retires its
  predecessor transport; advisory roster updates preserve a live transport.
  An unnegotiated responder transport has a bounded rebuild watchdog.
- **C2, terminal handshake failures:** PIN, policy, and suite failures remain
  terminal when their main channel closes. Room reconciliation no longer
  repeats an impossible handshake; a deliberate retry can still correct the PIN.
- **C7, transfer cancellation:** resumed channels wait for the current ratchet
  gate. A locally closed channel cannot masquerade as an authenticated peer
  CANCEL, and a frame that exhausts its pre-auth wait is dropped without
  destroying the transfer.
- **C5, scheduled cover:** late boundary timers and rejected timer handlers
  degrade and re-arm the scheduler instead of leaving it suspended forever.
- **C3, scheduled delivery:** the delivery budget follows the configured
  cadence, advances only on forward progress, and pauses while cover is
  suspended. Authenticated cancellation removes an incomplete receive from
  durable storage and the live room view.
- **C8, scheduled resume:** a retained send is re-derived and re-offered on
  the replacement authenticated runtime, with bounded generations and retries.
  A completion receipt arriving during the replacement wait still wins.

### Verification and limits

The browser matrix and actual site/server verification are recorded in
[the E2E report](docs/e2e/README.md). C6, C10, C11, C9's roster protocol half,
per-chunk scheduled receipts, and old-server socket-replacement recovery remain
explicit follow-ups in [ROADMAP.md](ROADMAP.md). This is a local release
candidate; no package, CDN asset, or deployment is published by this change.

## [0.14.7] — 2026-09-03

Three recovery gaps left open by 0.14.5, each one a case where the software
waited instead of acting. Still protocol v4; no wire shape changes. The room
PIN feedback needs a re-vendored app to be visible, and nothing here needs a
signaling-server change.

### Fixed

- An edge that re-authenticates in place now has ten seconds to finish. When a
  peer that slept comes back and re-binds its surviving connection, the peer's
  new handshake can be unreachable on that connection: its stream association
  accepts our new channels and not theirs. Recovery used to wait out the
  thirty-second handshake step timeout. It now rebuilds the edge at the
  deadline, which took a sleeping responder carrying an eight-mebibyte transfer
  from 37.5 seconds to 17.5 seconds, measured three times with identical
  results, transfer byte-exact and the sender reporting delivered.

- A room PIN that is rejected is now something you can see and answer. The SDK
  already classified the failure, but a rejected joiner is dropped from the
  roster before the app can attach the failure to anyone, so the room merely
  looked empty and the PIN could not be typed again. A handshake failure now
  carries the peer's stable Ed25519 identity, which is what lets an app show a
  rejected join without resurrecting a stale warning for a peer that has since
  reconnected under a new signaling id.

- An active room with nobody in it now asks again. A verified socket whose
  roster is empty, or whose peers have never authenticated, re-requests the
  room's peers on a backoff that stops the moment one appears, and never runs
  for an inactive room or an unverified socket. Recovery could not come from an
  inbound frame: the server answers a peer request by introducing you to the
  other members and sending the requester nothing, so a client whose
  introductions were lost had nothing to react to. Two healthy sockets could sit
  either side of an empty room indefinitely.

### Verification

The reproduction harness in `docs/e2e/desync/` gained a `--socket=stranded`
mode, which keeps a frozen client registered while cutting its signalling in
both directions until well past the thaw. It is the first scenario to leave two
healthy sockets with two empty rosters and no inbound frame able to start the
recovery, which is what the roster reconciliation had to be measured against:
both identity roles converge about six seconds after the fault clears, where
the same configuration previously never recovered at all. The relay's heartbeat
now goes through the same drop gate as every routed frame, because a real
network fault does not spare pings and sparing them was what made the client's
own liveness watchdog untestable.

Eight regression scenarios were re-run unchanged: baseline and socket-drop at
half a second, the twenty-second freeze in both identity roles with the socket
dropped and with it kept, the forty-five-second freeze, and both in-flight
transfer directions, all byte-exact.

### Changed

- The Emscripten pin moves 6.0.3 → 6.0.9, in `scripts/buildRelease.mjs`, both
  GitHub workflows and the two documents that state the toolchain. This closes
  a gap rather than opening one: 0.14.5 and 0.14.6 were packaged by hand around
  the version gate, against a compiler newer than the pin, so their provenance
  recorded a toolchain the README did not promise. The release script now runs
  its own validation again, and the version it enforces is the version the
  provenance records.

  The release artifact is unchanged by the move. `libcrypto.wasm` is
  byte-identical to the one 6.0.8 produced — 211,350 bytes, the same SHA-256
  and the same pinned SRI — so the optimized output converges across those two
  compiler releases even though the development build, which carries assertions
  and heap checks, does not. Only the attestation changed, and it now names the
  compiler the pin enforces.

- The release script no longer fails on the one documentation line it owns.
  `syncDocumentedIntegrity` rewrites the README's pasteable bundle `src`,
  version included, so that the pinned hash and the URL naming its build stay a
  matched pair — but the stale-version scan ran first and rejected exactly that
  line, so no release could pass validation without hand-editing it. That was
  the manual step the sync exists to remove. The scan now skips it and judges
  every other reference as before.

### Deployment note

No signaling-server change. An app must re-vendor this SDK for the PIN failure
to reach its interface, because the app reads the new identity field on a
handshake failure.

## [0.14.6] — 2026-09-03

Identity backup and restore. An identity lived in exactly one browser profile:
losing the profile lost the account, and the phrase-to-key derivation that could
have prevented that was exported but unreachable — nothing in the SDK ever
created a _stored_ identity from a phrase. These calls close that gap in the one
direction the derivation runs. Still protocol v4; no wire shape changes.

What the feature cannot do is as much of this release as what it can. Only an
identity **created** from a recovery phrase can be restored from one. The
derivation runs one way, so an identity that already exists — every identity the
SDK has generated to date, and every one it still generates on first connect —
cannot be exported to a phrase at all; the only route to a recoverable identity
is `createRecoverableIdentity()`, which _replaces_ the current one. Restoring is
not a merge either: it adopts the phrase's identity in place of whatever that
device held, and deletes the cross-signed X25519 identity so the next connection
regenerates and re-signs it. Contacts see both as an identity-key change,
exactly as they would after a purge.

### Added

- `createRecoverableIdentity({ strength?, password? })` replaces the identity in
  use with one derived from a fresh recovery phrase, and returns that phrase
  exactly once — 24 words by default, 12 at `strength: 128`. Neither the SDK nor
  its storage keeps a copy, by design: a phrase at rest is the identity at rest.
  The optional password is folded into the derivation and is never stored or
  checked, so restoring with a different one silently derives a different
  identity.

- `restoreIdentityFromMnemonic(mnemonic, password?)` adopts the identity a
  phrase encodes. The phrase is validated and derived before anything is torn
  down, so a mistyped one rejects with the new `InvalidRecoveryPhraseError`
  having disconnected nothing, and argon2id does not run holding the global
  lock. Only a phrase that derives a key opens the exclusive boundary a purge
  takes: no connection attempt, room operation or identity bootstrap can
  interleave, and any in-flight attempt is cancelled before it can write the
  outgoing identity back to storage. Inside it, signaling is disconnected, every
  room's WebRTC transport is brought to a terminal state, and the cross-signed
  X25519 identity is deleted for the next bootstrap to regenerate and re-sign —
  all three settle even when one fails, and a failure there aborts the swap
  rather than moving the identity out from under a transport that may still be
  live. The Ed25519 key is persisted before the in-memory identity is adopted,
  so a key that could not be stored never survives only until a reload. Rooms,
  messages, the address book and cached room PINs are kept, so the caller can
  reconnect to the same rooms; peers see the identity-key change exactly as they
  would after a purge. Signaling is left disconnected — call `connect()`
  afterwards.

- `getIdentityBackupStatus()` reports the current Ed25519 public key and whether
  a phrase can reproduce it, without requiring a connection first. The
  provenance is recorded at rest bound to the key it describes, and a flag that
  no longer binds to the stored key is reported as unknown rather than carried
  over: claiming recoverability for a key that was never derived from a phrase
  would hand the user a backup that restores someone else's identity. A newly
  generated identity — and the adopted legacy `localStorage` one — is recorded
  as `"random"`; an identity already in storage before this shipped has no
  record and reads `null`. Neither can be exported, and the only route to a
  recoverable one is to replace it.

- Identity-derivation provenance is persisted, because how an account key came
  into being is not derivable from the key and has to survive a reload. It is a
  non-secret record under a new `identityDerivation` id in the existing
  out-of-line `meta` store — no schema change, no `dbVersion` bump — carrying a
  record version, the flag, and the 32-byte Ed25519 public key it was written
  against. That binding is read inside the same transaction that writes the
  flag, so a concurrent rotation cannot be recorded as the key the claim
  describes. Bootstrap writes `"random"` on both paths that install an
  unrecoverable key, `createRecoverableIdentity()` and
  `restoreIdentityFromMnemonic()` write `"mnemonic"`, and the identity purge
  deletes the record as its own settlement step, after the key it describes is
  gone. A malformed row, a future record version, or a binding that no longer
  matches the stored key all read back as `null` rather than throwing: no
  protocol step depends on the value, so failing signaling bootstrap over it
  would be the worse error, and the fail-safe reading of an unreadable
  provenance hint is "this cannot be promised recoverable".

- `validateMnemonicWords(words)` and `validateMnemonic(phrase)` are exported.
  The first is synchronous — word count and wordlist membership, naming the
  first mistyped word — so a restore form can check on every keystroke; the
  checksum needs SHA-512, which Web Crypto only exposes asynchronously. The
  `MnemonicValidation`, `CreatedRecoverableIdentity`,
  `CreateRecoverableIdentityOptions`, `RestoredIdentity` and
  `IdentityDerivation` types are exported with them.
  `src/cryptography/mnemonic.ts` also gains `normalizeMnemonic(phrase)` and
  `validateMnemonicPhrase(phrase)` — the normalisation the derivation contract
  is now stated in terms of, and the full check reported in the same shape as
  the synchronous one — as module exports, not package-root ones.

### Changed

- Recovery-phrase normalisation is now part of the derivation contract: NFKD,
  runs of whitespace collapsed to one space, trimmed, lowercased. A phrase
  transcribed from paper or a password manager arrives with a trailing newline,
  a double space or an autocapitalised first word, and the wordlist lookup used
  to reject all of those outright. How a phrase was typed can no longer change
  the identity it restores. Every phrase that derived a key before was already
  canonical, so no existing backup changes meaning, and a known-answer test pins
  the public key of a fixed phrase to prove it.

- The mnemonic module is runtime-agnostic. It reached for `window.crypto`, which
  does not exist under Bun, Node or a worker, so every mnemonic path threw
  outside a document and none of it was covered by a test; it now goes through
  `globalThis.crypto` and fails loudly when Web Crypto is missing.
  `keyPairFromMnemonic()` also accepts an optional preloaded WASM module, like
  every other operation helper. Argon2id parameters and the salt scheme are
  untouched.

- Secrets on the mnemonic path are wiped: the argon2id seed and the salt after
  the key pair is built, the encoded password and its digest after the salt is
  taken, and the entropy and its hash after the words are formed.

- Documentation, no behaviour change: the recovery-phrase documentation
  described primitives nobody could reach, and now describes the shipped flow
  and what it costs — an identity created randomly cannot be exported, and
  becoming recoverable means replacing it, which contacts see as an
  identity-key change. The README's backup section states in the place a user
  looks for it that these phrases borrow the BIP-39 English words and nothing
  else, so no BIP-39 wallet restores one of these identities; 0.14.5 had already
  corrected the encoding claims themselves, and `docs/references.md` now says
  which of the two encodings sharing that wordlist is the one that restores an
  identity. `docs/getting-started.md` points at the contract, ADR-A1 in
  `docs/design-decisions-and-security-findings.md` records the shipped state and
  the one-way ("option A") decision, and `ROADMAP.md` no longer lists the SDK
  flow as missing.

### Verification

`npm run check` green on the release commit: lint, format:check, both typecheck
projects, 1224 tests / 0 failures across 146 files, and the standalone session
example printing OK.

Recorded 2026-09-03, before this release commit: a 17-step run through the real
app UI in headless Chromium, against the local signaling stack and a tarball
packed by hand from this source. Creating an identity from a phrase replaces the
random one; the phrase panel keeps its Done control disabled until the
written-it-down checkbox is ticked; a second peer joins, messages go byte-exact
in both directions, and the peer saves the contact; the first device is dropped
entirely; a fresh browser context restores from the 24 words and derives the
identical Ed25519 key; it rejoins under the same peer id, which the server
reissues because the key is reproduced exactly; messages flow byte-exact again;
and the peer's client raises no identity-key-change warning, because the key did
not change.

Not covered: that run is a recorded manual one, n = 2 over loopback, and is not
in the automated suite. Nothing migrates the identities already in the field —
one created before this release still reads `null` and still cannot be exported.

### Deployment note

No signaling-server change: this release adds no wire shape and no signaling
message, so the requirement is the one 0.14.5 already carries, `p2party-server`
0.1.1. Everything new is local — the identity API, one `meta` row, and the
mnemonic module.

The p2party.com Identity menu needs this SDK version: its "Back up identity" and
"Restore identity" dialogs call `getIdentityBackupStatus`,
`createRecoverableIdentity`, `restoreIdentityFromMnemonic` and
`validateMnemonicWords`, none of which exist before 0.14.6. A frontend that
vendors the SDK tarball must re-vendor this release for those dialogs to work at
all.

## [0.14.5] — 2026-09-02

Peer-edge transport binding and liveness. A phone backgrounded with its radio
off for less than the ~30 s ICE consent timeout woke holding a peer connection
that still read `connected`, while its peer had already torn that edge down and
built a fresh one. The woken side reused the stale transport, its zombie `main`
channel blocked a replacement, no handshake ever ran on the peer's new
transport, and the split was permanent until a manual reconnect: one side showed
the peer reachable and its sends failed as undelivered, the other showed no
handshake at all and its sends hung forever. This is still protocol v4 and
changes no wire shape; every change below is on the local recovery path.

### Fixed

- A peer edge is now bound to the DTLS certificate it was authenticated
  against. When the remote certificate on an incoming description differs from
  the one already applied, the edge is re-authenticated rather than reused: the
  in-flight handshake transcript is rejected, the ratchet-gate lease is
  replaced, and the PQ orchestrator, ratchet, message-key caches and scheduled
  cover of the old certificate are destroyed. Keeping a ratchet across a remote
  certificate change also violated transport binding, since the handshake
  transcript binds both DTLS fingerprints.

  An edge that has been _authenticated_ on this connection is REPLACED rather
  than rebound in place, because the old SCTP association is dead on the far
  side but still writable locally: the replacement `main` opened before DTLS
  re-ran, the handshake read the old remote certificate out of `getStats()` and
  failed as a fingerprint mismatch. A never-authenticated connection is still
  rebound in place, and at most once — a second fingerprint change replaces it,
  so a peer that keeps presenting new certificates always converges on a
  replacement instead of livelocking against a local certificate the peer has
  already retired.

- An answer carrying the DTLS fingerprint of a transport this side has retired
  is discarded, with its queued ICE, before anything is built or applied. A
  fresh connection's first `setRemoteDescription` had no binding check at all —
  there is nothing on the wire correlating an answer with the offer it answers —
  so a stale answer drained from a frozen peer's socket backlog could bind a
  brand-new connection to a dead certificate, after which the correct answer was
  dropped as stale and neither transport ever connected. Offers are deliberately
  not blocked: an offer on a retired transport is evidence that retiring it was
  premature, and answering it rebinds the edge immediately. The retired set is
  bounded to 4 fingerprints per edge with a 120 s TTL, and forgotten when a room
  is left or purged, so a peer can never be locked out.

- Every failure teardown re-dials the room, under its own debounce budget.
  A grace-timer teardown, a `main` channel close or error, and a handshake
  transport failure previously either re-dialed under the room-join budget — which
  the reconnect's own roster request had just consumed — or not at all, because
  `disconnectFromPeer` nulls the handlers before closing and `close()` fires no
  `connectionstatechange`. Deliberate teardowns (the public `disconnectFromPeer`,
  purge, leave, address-book removal) still never re-dial, and neither does a PIN
  or policy failure, which would only burn another attempt against the throttle.
  A first offer that is never answered is torn down and re-dialed after 15 s.

- A handshake attempt that has been superseded now dies quietly. An in-place
  edge re-authentication rejects the transcript on a connection it deliberately
  keeps alive, and the `main` channel's catch had no stale-lease guard, so it
  read its own supersession as a transport failure: it dispatched a `failed`
  status over the `authenticating` the reset had just set, closed the connection
  the reset meant to keep, and re-dialed. It now closes only its own channel.

- A send to a peer that never authenticates fails with a clear error inside a
  bounded wait instead of hanging forever. Every gate wait on the send path
  (reconcile, scheduled fan-out, and transfer cipher binding) now races the
  ratchet gate against a 45 s budget — chosen to outlast the 30 s handshake step
  timeout, so a handshake that fails on its own still rejects the gate first —
  and surfaces "Peer is not authenticated on this transport: the handshake did
  not complete within the wait budget" as that peer's outcome.

- A half-open signaling socket is detected instead of being believed. When a
  page freezes with the radio off, the server drops the client after a missed
  ping, but no local `close` event fires until the TCP stack gives up, so Redux
  kept reporting a live verified socket and nothing reconnected. A heartbeat
  watchdog with an injected clock now declares the socket dead after 25 s
  without an answered server heartbeat, checking every 5 s and immediately on
  `visibilitychange`, `pageshow`, `online` and `focus` because timers are
  throttled while the page is hidden. The close bookkeeping became one shared
  run-once settlement that the watchdog invokes directly.

- `RTCPeerConnection` operations settle when the connection closes underneath
  them. Closing a connection aborts its in-flight operations without settling
  their promises, so an awaited `addIceCandidate` or `setRemoteDescription` that
  raced a teardown never returned — stranding the per-peer negotiation mutex and,
  because those dispatches are awaited from the socket's strictly serial ingress
  queue, stopping every later frame on that socket (measured: a peer's
  introductions went unanswered for two minutes after a candidate raced a
  teardown). Each operation is now polled alongside the transport and settles on
  its own result, on `closed`, or on a timeout; an abandoned operation's later
  rejection is consumed.

- An interrupted transfer resumes across an edge re-authentication instead of
  being reported as a peer cancellation. A transfer belongs to the ratchet
  generation it was sealed under, identified by that generation's gate lease:
  the sender's cancel classifier now also requires the lease to be unchanged, so
  a locally retired channel falls through to resume, and the cipher-binding
  shortcut is generation-aware, so a re-bind on the same connection re-runs the
  gate wait and the ratchet step instead of sealing with a key that was just
  wiped. A re-bind that fails owes the transfer another of its bounded resume
  attempts; a genuine cancel and a gate-wait timeout stay terminal. The
  re-authentication itself now retires every channel of the old generation
  (each per-message channel plus any stale registry entry, not only `main`),
  because a channel carrying that generation's lease could only have its next
  inbound frame rejected as unauthenticated application data, which closed the
  channel and cascaded into tearing down the very edge the re-bind exists to
  keep.

- Documentation only, no behaviour change: the roadmap's "Where things stand"
  and "Near term" were re-checked claim by claim against the source and the
  deployed services; the README's `sealed.root` length (64 bytes, SHA-512), its
  CDN and npm install paths (which pointed at objects that answer 404), and its
  recovery-phrase description (p2party's word encoding is not BIP-39 — SHA-512
  checksum, 12-48 words, argon2id seed — and nothing calls it yet) were
  corrected; `docs/session-api.md` and `SessionCryptoOptions` now say what
  `wasmLoader.ts` actually does (packaged file first with an SRI check on Node
  and Bun, CDN only as a fallback); a `protocol-v3` label on a `protocolVersion:
4` interface was dropped; and the claim that sparse-PQ control cells
  substitute into scheduled cover slots was removed from the 0.13.0 entry and
  `coverRuntime.ts` — no such code has ever existed.

### Verification

A reproduction harness of two separate headless-Chromium processes, one
SIGSTOPped whole-process-tree with the kernel receive buffers of its UDP host
candidates flooded (a phone asleep with the radio off), against a Bun relay
mirroring the signaling server's message flow. It is preserved with its pass
criteria in `docs/e2e/desync/` and `docs/e2e/README.md`.

Recorded 2026-09-02: the seven-scenario matrix passes — baseline, socket drop,
a 20 s freeze in both identity roles with the socket dropped and with it kept,
and a 45 s freeze — with both sides re-authenticating 1-6 s after wake and
exchanging byte-exact messages in both directions by 6.5 s (0 s and 0.5 s
respectively in the two scenarios with no wake). Four in-flight 8 MiB transfer
configurations complete byte-exact with the sender resolving `delivered`; the
configuration that previously failed deterministically now passes 3/3. Unit and
integration suite: 1196 tests, 0 failures.

Known follow-up, recorded rather than claimed fixed: in the one configuration
where a frozen identity _responder_ carries an in-flight transfer, convergence
takes ~37 s rather than ~7 s, because the surviving transport's SCTP
association accepts our new streams but not the peer's, so recovery waits out
the 30 s handshake step timeout. The outcome is correct; the latency is not.

Not covered: an in-flight send does not survive reloading the sending page (a
reloaded receiver does resume, by replaying receipts for the leaf-hashes it
durably holds), and the harness runs n = 2 over loopback.

### Deployment note

No signaling-server change is required: 0.14.5 is wire-compatible with
`p2party-server` 0.1.1, which 0.14.4 already required, and every change is on
the SDK's local recovery path. Frontends that vendor the SDK tarball must
re-vendor it to get the fix; nothing in the browser mesh recovers a stale edge
without the new SDK on at least the woken side.

## [0.14.4] — 2026-07-28

WebRTC, signaling, TURN, and terminal-purge correctness. This is still protocol
v4 and preserves the existing room invitation UX; it does not claim the future
blind-rendezvous threat model.

### Added

- Correlated room requests and room-leave acknowledgements. Every new room
  request carries a UUIDv4 echoed by the server, so a delayed response cannot
  configure the wrong room. `purgeRoom()` sends an exact
  room-capability-bound `leaveRoom`/`roomLeft` exchange—even before a server
  room UUID exists—and exports
  `RemoteRoomRevocationUnconfirmedError` for offline or non-acknowledging
  servers; local WebRTC, memory, and durable room state are terminal before
  that error is reported, without rotating the socket shared by other rooms.
- Managed TURN credential lifecycle. Room responses may carry bounded TURN
  URLs, username, credential, and absolute expiry. Caller-provided
  `RTCConfiguration` remains a separate source of truth; managed relay entries
  are merged, applied to every live peer connection, proactively refreshed,
  and removed or failed closed at expiry.
- Explicit signaling resource budgets: the browser's per-socket ingress FIFO
  is capped at 128 frames and 2 MiB, room rosters and live/initializing mesh
  edges are capped at 64 peers, channel state is bounded, and unknown-peer ICE
  lock state is released after each operation.

### Changed

- The coordinated protocol-v4 room wire is intentionally strict and breaking:
  `roomRequestId`, `roomUrl`, `roomLeaveId`, and absolute TURN expiry use one
  exact shape. There is no legacy request, response, credential, or
  acknowledgement fallback. Existing invitation URLs and the room-join UX are
  unchanged.
- `connectToSignalingServer()` remains available only as a thin delegate to the
  canonical room connection path. First joins, reconnects, and frontend
  reconnect requests therefore share one policy/admission implementation.

### Fixed

- A send started while an authenticated peer edge is undergoing its bounded ICE
  restart no longer fails immediately as `not-connected`. Immediate and
  scheduled fanout wait through the repair window, then either use the recovered
  edge or return the normal per-peer failure result.
- Signaling frames are processed in arrival order instead of allowing async
  WebSocket handlers to overlap. Exact server heartbeats are answered
  synchronously so slow IndexedDB, SDP, or ICE work cannot create a false
  disconnect; protocol data and malformed heartbeat lookalikes cannot use that
  bypass.
- Fresh socket proof now refreshes every active room, while exact-server
  binding prevents retained capabilities from being disclosed to a different
  rendezvous URL after a disconnect.
- Socket attempts, joins, disconnects, room purges, identity purges, and full
  purges are serialized so a delayed IndexedDB, proof, or WebRTC operation
  cannot resurrect terminal state. Full purge removes room capabilities from
  memory instead of retaining policy tombstones.
- TURN rotation updates live `RTCPeerConnection` configuration before
  restarting negotiated ICE, rolls back atomically on failure, scopes timers
  and responses to their exact generation, and closes rather than continuing
  with an expired or partially applied generation.
- Long-lived WebRTC callbacks read the current authenticated peer identity
  instead of sending a creation-time `peerId` on a replacement socket.
  Unknown or inactive-room introductions, SDP, and ICE now fail closed.
- PIN-room reconnects pass through the same persisted-policy admission path as
  first joins; the legacy reconnect helper can no longer bypass the PIN vault
  or reactivate an inactive room with default policy.
- Release packaging now copies the README only after synchronizing the exact
  bundle and worker SRI values, then verifies those values inside the packed
  tarball.
- Documentation only: the 0.13.0 entry below and the header comment in
  `src/handlers/coverRuntime.ts` both said sparse-PQ control cells substitute
  into scheduled cover slots. No such code has ever existed. The one outbound
  path for a control cell is the orchestrator's `sendControlFrame`, whose sole
  implementation writes to the persistent `main` channel, in scheduled rooms as
  well as immediate ones; the runtime's `"control"` cover job carries scheduled
  receipts. Both statements corrected. No behaviour changed.

### Deployment note

Confirmed remote room unlinking and room-scoped TURN configuration require the
matching `p2party-server` 0.1.1. This is a coordinated protocol-v4 cutover:
room request correlation, managed TURN responses, and room-leave
acknowledgements use one mandatory wire shape with no older-server fallback.

The matching server release also serializes each socket's signaling frames,
bounds retained work, lets only an exact pong from the proved current socket
owner bypass slow work, and rechecks exact source and target ownership after
every awaited database/routing boundary. Same-identity fencing and membership
ordering across different server processes remain explicit nonclaims; 0.1.1
does not implement blind rendezvous or hide rooms, identities, or the social
graph from the signaling operator.

## [0.14.3] — 2026-07-27

### Added

- `getTransferAcks(roomId, transferId)`. Live outbound progress for one logical
  send: for every peer edge, how many chunks that peer has receipted so far and
  whether the transfer completed. Pair it with the message row's `totalChunks`
  for a percentage.

  The sender already knew this -- every receipt lands in the have-set that
  drives selective retransmit -- but nothing outside the module could read it,
  so a UI could say "sending" and then show nothing at all until the transfer
  settled. On a large file that is a progress bar's worth of silence.

  The counts are real chunks, not frames: a decoy receipt does not resolve to a
  staged chunk on the sender, so cover traffic never inflates the number. Wire
  totals including cover remain derivable as `totalChunks * WIRE_CHUNK_FRAME_LEN`.

  Derived from the same state selective retransmit uses, so it cannot drift
  from what the sender believes was delivered. Read-only and defensively
  copied; polling it never affects the transfer.

## [0.14.2] — 2026-07-26

### Added

- `getRoomStats(roomId)`. Aggregate history for one saved room: message counts
  split into sent and received, byte totals for each direction, and the
  distinct peers this device has received from. The arithmetic runs inside the
  database worker rather than shipping every `MessageData` row to the main
  thread so a UI can sum a few numbers, which for a busy room means serialising
  thousands of objects across the worker boundary on every render.

  Sizes are logical message bytes, not wire bytes. p2party pads everything to
  uniform 65,490-byte cells, so what crossed the network is always larger and
  is a property of the padding policy rather than of the conversation.
  A partially received message counts what arrived, not what was promised, so
  an abandoned transfer cannot inflate the total.

## [0.14.1] — 2026-07-26

Cross-browser and release-integrity fixes. No wire change: 0.14.0 and 0.14.1
peers interoperate.

### Fixed

- **p2party could not connect at all in Firefox.** The post-connect DTLS check
  reads the live certificate from `getStats()` and fails closed when it cannot
  confirm it. Firefox implements neither the `transport` stat nor `certificate`
  rows, so every peer edge aborted with a fingerprint mismatch that was really
  a browser unable to answer the question. A browser reporting no certificate
  statistics now proceeds with a warning; where the browser can answer, a
  disagreement is still fatal.
- A peer edge that entered `disconnected` was torn down after eight seconds
  with no attempt to repair it, so a room quiet for a few minutes failed the
  next send with `not-connected` while the roster still listed the peer. The
  edge now attempts an ICE restart first.
- Redux logged a non-serializable-state warning on every send and every ICE
  candidate. RTK Query echoes a mutation's arguments — live `RTCDataChannel`
  and `RTCIceCandidate` handles — back on each action; both API slices are now
  exempt from that check while application reducers stay checked.
- The CDN immutability guard compared gzip bytes, which embed an MTIME, so
  re-running a published tag reported a violation that had not happened. It now
  compares decoded content.
- Crypto provenance recorded the raw `emcc --version` banner, which differs by
  install method (`6.0.3-git` from Homebrew, `6.0.3 (<commit>)` from emsdk) for
  the same compiler and byte-identical WASM. It records the semantic version,
  so any Emscripten 6.0.3 reproduces the artifact and the provenance.
- The failure log said "protocol-v3 handshake failed" on protocol v4.

## [0.14.0] — 2026-07-26

Developer experience, plus an Emscripten toolchain bump. No wire change: v4
peers on 0.13.0 and 0.14.0 interoperate.

### Added

- `joinRoom()` and `waitForRoom()`. Learning a room's id previously required
  hand-rolling a store subscription with a mutable `unsubscribe` binding, a
  synchronous re-check for the already-joined case, and no timeout — thirteen
  lines for one string. `waitForRoom()` owns that wait, with a timeout and an
  `AbortSignal`; `joinRoom()` is `connect()` plus the wait.
- `waitForPeers()`. Resolves once the room has authenticated peer edges — not
  merely present ones. Waiting for a peer to _appear_ is the bug callers
  actually wrote: a peer is in the room a beat before its protocol-v4
  handshake completes, and a send in that window is skipped as
  unauthenticated, so the message silently goes nowhere. Takes a peer `count`,
  a timeout, and an `AbortSignal`; on timeout it reports how many peers did
  authenticate.
- `onMessage()`. Fires once per fully-arrived message with the payload already
  decoded, replacing a manual `store.subscribe` diff against
  `room.messages` plus a `readMessage()` call. A throwing handler is isolated.
- `setDebugLogging(boolean)`, and the `p2party:debug` localStorage key.
- `examples/browser-mesh/` — a runnable two-tab page, and `docs/wire-format.md`,
  moved out of the README.

### Changed

- Diagnostic logging is off by default. 34 `console.log` calls across the
  signaling, WebRTC and middleware paths filled an embedding application's
  console — `[roomListenerMiddleware] setRoom: {...}` on every room change —
  with no way to silence them. They are retained but gated; errors and
  warnings are unaffected.
- The Emscripten pin moves 6.0.2 → 6.0.3, so `libcrypto.wasm` and its SRI
  change. CI and the release workflow move with it.
- `MessageDeliveryError` is exported, and `handle.done`'s rejection is
  documented where callers meet it.
- Install is `npm install p2party`, with `npm audit signatures` for checking
  release provenance.

### Fixed

- `error instanceof MessageDeliveryError` on a rejected `handle.done` could
  never be true, which is the check the docs told callers to write. RTK Query
  serializes an error thrown from a `queryFn` into a plain object, discarding
  the prototype and the `result` field carrying the per-peer outcomes;
  `sendMessageQuery` now returns `{ error }` so the instance survives.
- The release build no longer ships documentation naming a version other than
  the one being released. The check derives its flag set from the CHANGELOG's
  own release headings and scans every tracked Markdown file, exempting only
  the files whose purpose is recording history. The previous allowlist omitted
  `ROADMAP.md`, which had drifted to `0.13.0`.
- `getDBPeerIsBlacklisted()` fails closed. A worker error resolved it to
  `false` — "not blacklisted" — so a database fault silently readmitted a
  blocked peer. Worker `error`/`messageerror` events now reject every pending
  call instead of leaving them hanging forever.
- The room listener effect no longer leaks an unhandled promise rejection into
  the host application when IndexedDB is unavailable.
- `scripts/buildRelease.mjs` still packaged `docs/protocol-v3-security.md`,
  renamed in 0.13.0 — the release build failed at the copy step.

## [0.13.0] — 2026-07-25

Protocol **v4**: a clean, incompatible wire/session break (v3 peers and
persisted v3 crypto rows are not resumed). Adds sparse post-quantum healing
and room-wide scheduled timing cover.

### Added

- **Sparse PQ healing (immediate mode).** An authenticated 64-bit PQ epoch is
  carried in every uniform 65,490-byte cell and mixed into the message AEAD
  AAD. A store-free sparse-PQ state machine performs standard ML-KEM
  OFFER/ADVANCE/ACK exchanges; a live WebRTC orchestrator drives due-time
  initiation (64 messages / 24 h, stable-role turn, quiescent boundary),
  exact-frame retransmission (5 s × 8), and fail-closed fork/exhaustion
  handling. Combined message keys live in an epoch-bound active receive-key
  collection persisted in one atomic encrypted edge checkpoint alongside the
  Double Ratchet.
- **Scheduled timing cover.** An authenticated room policy opens exactly
  `coverLanes` fixed-schedule lanes per edge, each emitting `coverFramesPerCell`
  authenticated 65,490-byte cells per epoch for `coverDurationEpochs`, closing
  only at cycle boundaries. Real message chunks, receipts, and an encrypted
  CANCEL substitute into scheduled slots; dummy cover cells fill the rest.
  (This entry originally also listed sparse-PQ control cells. It was wrong when
  written and is corrected here: a PQ control cell has only ever ridden the
  persistent `main` channel, in every room. See the 0.14.4 note below.)
  Absolute room-phased cycles derived from the policy hash; browser
  visibility/freeze/pagehide/offline suspend cover and resume only at a future
  boundary. Surfaced status (`starting|active|degraded|suspended|stopped`) so a
  browser-imposed gap is never claimed as cover.
- **Public session API v4.** `pqEpoch` / `healingInProgress`, PQ-combined
  `encrypt`/`decrypt`, snapshot format 4 (rejects v3) carrying the PQ machine +
  active receive keys, and a store-free `prepareHealing`/`acceptControlFrame`/
  `pendingControl` control surface with an explicit persist-before-send
  contract.

### Changed

- `PROTOCOL_VERSION` is now `4`; the public epoch is an authenticated u64 (was
  a fixed reserved zero byte). `CHUNK_PLAINTEXT_LEN` drops from 65,412 to
  65,405 bytes (the seven epoch bytes consume padding); the outer cell stays
  exactly 65,490 bytes. Room-policy encoding/hash KATs updated for the v4
  wire-version byte.

### Verified

- Full source gate green (lint, format, typecheck, tests, standalone example).
- Real headless-Chromium E2E: immediate sparse-PQ mesh at n=2/3/4; scheduled
  cover lanes over real WebRTC; and a full app-stack run (Redux + IndexedDB +
  WebRTC) delivering byte-exact messages in immediate, PIN, and scheduled
  rooms.

## [0.12.0] — 2026-07-24

### Added

- Authenticated room-wide ML-KEM-512, ML-KEM-768 (default), and ML-KEM-1024
  bootstrap profiles. The selected suite is fixed before the handshake and
  bound into framing, channel input, root KDF domains, confirmation proofs,
  ratchet persistence, and standalone snapshots; there is no negotiation,
  inference from length, downgrade, or classical fallback.
- A third chained handshake confirmation. The initiator proof commits to the
  responder proof, the responder FINISH commits to both, and the initiator
  cannot establish until FINISH verifies.
- Compact 256-bit room capabilities (43-character unpadded base64url),
  versioned fragment invites, strict legacy-hex normalization, and an optional
  checksum-protected 24-word encoding of the same capability bytes.
- An internal sparse PQ-healing state-machine core. Production nonzero epochs
  remain gated on crash-safe persistence, authenticated control routing,
  message-key integration, and scheduler wiring.

### Fixed

- Concurrent room joins now allocate every signaled WebRTC edge, restoring the
  intended n-party full mesh rather than leaving identity-initiator edges idle.
- WebCrypto randomness is staged through fixed `ArrayBuffer`s before entering
  resizable WebAssembly memory, restoring compatibility with newer Chromium.

### Security

- Tampering either of the first two key-confirmation proofs now prevents both
  endpoints from completing. A tampered final FINISH is rejected by the
  initiator. As with every finite handshake over a lossy transport, dropping a
  valid last packet can still leave the sender complete while the receiver
  waits; this is an availability/common-knowledge boundary, not key disclosure.

### Release engineering

- npm and `package-lock.json` are now the release dependency authority. Package
  exports and files are allowlisted, direct source-tree publishing is refused,
  and tagged npm releases carry provenance.
- Pull requests build the pinned cryptographic source before running checks.
  Tagged releases publish immutable versioned CDN objects, fetch the public
  WASM back, and verify its exact bytes, SHA-256, and SRI before npm publication.
- Release validation now pins and hashes the vendored mlkem-native source tree
  and p2party wrappers, packages the provenance manifest and third-party
  notices, and rejects unexpected tarball entries.
- Added security, contribution, conduct, and attribution metadata for public
  development.

## [0.10.0] — 2026-07-23

Protocol v3 is an intentional wire break. Versionless, legacy, and downgraded
peers fail closed.

### Added

- Mandatory X25519 interactive 3DH plus ML-KEM-768 bootstrap for every peer
  edge; PIN rooms additionally authenticate with CPace.
- Per-peer Double Ratchet message encryption, wrapped persistent ratchet state,
  DTLS fingerprint binding, exact tagged receipts, and room/peer-scoped
  transport ownership.
- Store-free `p2party/session` exports: `createSession`, `restoreSession`, and
  `generateSessionIdentity`, usable outside browsers.
- Per-message transfer handles with cancellation and per-peer mesh delivery
  outcomes.

### Changed

- Outbound transfers now have independent random identities, including
  concurrent sends of identical content.
- The WASM release uses an exact stable libsodium source commit through its
  configured build, public APIs, checked initialization, no LTO, and a packaged
  provenance manifest.
- The SDK is now licensed under Apache-2.0.

### Not included in 0.10.0

Scheduled timing cover, sparse post-quantum ratchet healing, server-blind
rendezvous, and the private BitTorrent extension are next-version work, not
0.10.0 shipped properties.

## [0.9.2] — 2026-07-21

Receive-side storage for files is re-architected so a received file's bytes live
in exactly one place — its disk-backed OPFS file — instead of being buffered in
IndexedDB and reassembled on read. This halves peak storage for large transfers
and makes reload-resume fill only the still-missing gaps. **No wire-protocol
change** and **no public-API change** — `readMessage` still returns a disk-backed
`File`; a 0.9.2 peer interoperates with 0.9.1/0.9.0.

### Changed

- **Receive-time OPFS writes (no double storage).** Each received real FILE chunk
  is now written straight into a per-message OPFS file at its byte offset
  (`chunkIndex × uniformSize`) as it arrives — out of order — into a file
  pre-sized to the total size (zero-filled). IndexedDB keeps only the per-chunk
  leaf-hash "have-set" (bytesless records), not the bytes. Previously every
  received chunk's bytes were stored in IndexedDB **and** the whole file was
  reassembled into OPFS on read, doubling peak disk for the duration; that
  reassembly pass is gone. `uniformSize` (real bytes per full chunk) is a
  per-send tunable not carried on the wire, so it is learned empirically
  (`max(realLen)`, exact after two chunks or from chunk 0); the ≤1 chunk that
  arrives before it is known is kept in IndexedDB and migrated into OPFS when the
  file is opened.
- **Reload-resume fills only the gaps.** Because the OPFS file (with zeros in the
  not-yet-received gaps) and the leaf-hash have-set both persist across a page
  reload, a resumed transfer overwrites only the remaining gaps rather than
  restarting. The have-set is a strict subset of the bytes actually on disk
  (bytes are written before the record is recorded), so a resumed sender never
  skips a chunk whose bytes are missing.

### Notes

- Text messages and the sender's own copy of a sent file are unchanged (still
  stored in IndexedDB); only the receive path for files changed.
- Where worker OPFS is unavailable (very old browsers), received file bytes fall
  back to IndexedDB and the in-memory `Blob` read path, exactly as before.

## [0.9.1] — 2026-07-21

Reliability and scale for the peer-to-peer file transfer layer: an in-flight
transfer now survives a dropped connection, and arbitrarily large files stream
through disk instead of ever sitting in memory. **No wire-protocol change** — a
0.9.1 peer interoperates with a 0.9.0 peer.

### Added

- **Resume-on-reconnect.** An in-flight message no longer fails when the WebRTC
  connection is fully torn down and re-established mid-transfer (network drop,
  ICE failure, peer refresh). The sender re-opens its per-message channel on the
  peer's fresh connection and continues; the receiver re-emits the leaf-hash
  receipts for the chunks it already holds, so only the still-missing chunks are
  resent — no full re-send, no wire change. Reconnect recoveries surface in the
  existing `retransmits` telemetry.
- **Arbitrary large files (GB+), never held whole in RAM.**
  - _Send:_ the whole-message SHA-512 is now computed incrementally, streaming
    the file from disk one window at a time through a new WebAssembly streaming
    hash — the file is never fully loaded to hash it.
  - _Receive:_ a completed file is reassembled by streaming its stored chunks
    straight to a disk-backed file in the **Origin Private File System (OPFS)**
    inside the storage worker, and `readMessage` returns a disk-backed `File` —
    the whole file is never built as an in-memory `Blob`. Reassembly is
    idempotent and content-addressed (repeat reads are O(1)); concurrent reads
    of the same file are coalesced; assembled files are reclaimed when the
    message or database is deleted.
- **`getSendChunksCount(hashHex)`** — a read-only diagnostic returning how many
  outbound chunks are still buffered for a message (0 once a send completes or is
  abandoned). Useful for surfacing send-buffer usage.
- **`readMessage(merkleRootHex, hashHex?, materialize?)`** — a `materialize`
  flag (default `true`, backward-compatible). Pass `false` to read a completed
  file's metadata (name/size/category) **without** reassembling the file — so a
  UI can render list previews and file bubbles cheaply and only materialize the
  `File` on open/download/save. Consumers can then offer a "Save as…" that
  streams the disk-backed `File` straight to a user-chosen location
  (`showSaveFilePicker`) without ever holding it in RAM.

### Changed

- The per-message channel's completion close now drains its send buffer before
  closing (mirrors the graceful-close path), so a completing transfer never
  wipes an un-flushed frame.

### Fixed

- The sender's per-message send buffer (`newChunks`) is now reliably reclaimed
  from IndexedDB after a transfer completes **or** is permanently abandoned —
  previously an edge case could leave a completed/aborted transfer's data behind.

### Browser support

- The **never-in-RAM** guarantee for large-file receive applies to browsers with
  worker OPFS: Chrome/Edge, Firefox 111+, and Safari 16.4+. Older browsers fall
  back to an in-memory reassembly (correct, but memory-bound).

### Deploying 0.9.1

This release adds new exports to `libcrypto.wasm` and pins the WASM URL to
`@0.9.1` (`cdn.p2party.com/@0.9.1/libcrypto.wasm`), leaving `@0.9.0` untouched
for existing clients. To publish:

```sh
npm run predist      # rebuild the production WASM + re-pin its SRI
npm run uploadcdn    # upload the WASM to the CDN (needs AWS credentials)
```

The JavaScript that calls the new streaming-hash export cannot run until the
`@0.9.1` WASM is live on the CDN. The signaling server is unchanged and does not
need redeployment.

## [0.9.0] — 2026-07-20

Protocol-v2 security hardening and the reliable-transfer foundation.

### Security

- Bind per-chunk sender authentication to a domain-separated transcript
  (`DOMAIN || merkle_root || ephemeral_pk`) so a signature harvested from the
  server-challenge oracle cannot be replayed as chunk authentication.
- Merkle tree: domain-separated node hashing and odd-node promotion
  (CVE-2012-2459 class), and reuse of the verified leaf hash.
- Tier-1 hardening: BigInt rejection sampling for range RNG, WASM heap-leak and
  zeroization fixes, and stricter bounds validation.
- Updated libsodium and rebuilt the WASM.

### Reliability

- Selective retransmit / reconcile: receipts are the have-set; the sender resends
  only the chunks a receiver hasn't acknowledged, until completion.
- Wait-for-channel-open before the first send; drain-before-close; read-receipt
  count uniformity; and per-message transfer telemetry (total/real chunk counts,
  retransmits).

[0.12.0]: https://github.com/p2party/p2party-js/releases/tag/v0.12.0
[0.10.0]: https://github.com/p2party/p2party-js/releases/tag/v0.10.0
[0.9.2]: https://github.com/p2party/p2party-js/releases/tag/v0.9.2
[0.9.1]: https://github.com/p2party/p2party-js/releases/tag/v0.9.1
[0.9.0]: https://github.com/p2party/p2party-js/releases/tag/v0.9.0
