# Getting started with p2party

p2party is a set of packages under `@p2party/`, each with its own version:

- `@p2party/rooms` — rooms kept by their members: invitations, the
  words-and-PIN door, per-recipient encryption, files and recovery, and
  `purge()`. `@p2party/rooms/words` is the room words list. See
  [Room API](room-api.md).
- `@p2party/session` — the protocol-v4 handshake and message cryptography,
  without WebRTC, storage or `window`. Use it with Node, Bun, a native shell,
  tests, or your own transport. See [Store-free session API](session-api.md).
- `@p2party/session/identity` — the account identity this browser keeps in
  IndexedDB, its recovery phrase, and the purge that deletes it. It opens no
  connection.
- `@p2party/session/contact-verifier` — the contact signature verifier on its
  own.
- `@p2party/crypto`, `@p2party/protocol`, `@p2party/net` and
  `@p2party/rendezvous` — the cryptography, the wire constants, the network
  clients and the blind rendezvous client that the others are built on.
  [Source layers](layers.md)

These were the entries `p2party/room`, `p2party/session`, `p2party`,
`p2party/room-words` and `p2party/contact-verifier` of the `p2party` package,
which stops at 0.24.1.

Install is in the [README](../README.md#install). This guide assumes you have
the package and picks up from there.

## Back up and restore an identity

The account identity is a signing key pair in browser storage, and only an
identity created from a recovery phrase can be brought back after that storage
is gone. `getIdentityBackupStatus()` says whether one is stored and which kind
it is, `createRecoverableIdentity()` replaces it with one a phrase reproduces
and returns that phrase exactly once, and `restoreIdentityFromMnemonic()`
stores the identity a phrase encodes. The derivation is one way: an identity
generated randomly cannot be exported to a phrase. The full contract is in the
[README](../README.md#back-up-and-restore-your-identity).

## Purge

`purgeIdentity()`, from `@p2party/session/identity`, deletes the stored
identity alone: its signing key and the record of how it was made; whatever
else p2party stores stays. `purge()`, from
`@p2party/rooms`, deletes everything the packages store on the origin: the identity and its database, the rooms kept for a reload, the
received files in the origin's private file system (the rooms' and those of
older releases), the room rows in localStorage, and this tab's reload
handoffs in sessionStorage. Older releases kept rows in localStorage under
generic names (`publicKey`, `secretKey`, `peerId`, `challengeId`,
`challenge`, `signature`); `purge()` removes such a row only when its value
has a form those releases wrote, so the page's own row under the same name
stays. Under `secretKey`, which held the plaintext account key, it removes
anything that may be key material: hex or base64 of any length, or a PEM
block. Close the page's rooms first: a room still open keeps writing. Every
step runs even when an earlier one fails. A file the browser refuses to
remove makes `purge()` reject with `StorageFailedError` (its `failures` give
each entry's `path` and the browser's error) after everything else was done.
Neither touches the network.

The identity survives an upgrade: a database an earlier release left keeps
its identity rows, and loses everything else.

An upgrade cannot be rolled back. Once a browser has opened the database with
0.24 or later, or with its pre-releases from 0.24.0-room.7 (schema 27), or
with `@p2party/session`, an older SDK cannot open it: the browser
refuses to open a database at a lower version, so that SDK's identity calls
fail. The identity is not lost, but it is unreadable until the newer SDK runs
again.

## Package artifacts and WASM

Each package ships ES modules with declarations, its README, CHANGELOG and
license. Every declaration file is an ES module one (`.d.mts`), so TypeScript
type-checks the packages with `skipLibCheck` off under `bundler`, `preserve`,
`node16`, `node18`, `node20` and `nodenext` module settings alike, and refuses a
default import, as Node does. Beyond the entries above:

- `@p2party/crypto/libcrypto.wasm` — the exact compiled cryptographic module;
- `@p2party/crypto/libcrypto.provenance.json` — source, toolchain and digest
  provenance;
- the identity database's worker is no file of its own:
  `@p2party/session/identity` carries its source and starts it from a `blob:`
  URL on the first database call, so the page's CSP must allow
  `worker-src blob:`. Where it does not, each identity call rejects with
  `DatabaseWorkerError`, which says so and carries the browser's error as its
  `cause`.

In a browser, `@p2party/crypto` fetches the WASM of its own version from the
CDN under a build-pinned SHA-512 Subresource Integrity value. Its JavaScript
and WASM are one release unit: never pair them across versions. Self-hosting
those bytes, and passing them directly to `@p2party/session`, are both covered
in the
[README](../README.md#local-self-hosted-or-release-pinned-wasm).
