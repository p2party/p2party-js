# Getting started with p2party

p2party has these entry points:

- `p2party/room` — rooms kept by their members: invitations, the
  words-and-PIN door, per-recipient encryption, files and recovery. See
  [Room API](room-api.md).
- `p2party/session` — the protocol-v4 handshake and message cryptography,
  without WebRTC, storage or `window`. Use it with Node, Bun, a native shell,
  tests, or your own transport. See [Store-free session API](session-api.md).
- `p2party` — the account identity this browser keeps in IndexedDB, its
  recovery phrase, and the purges that delete it and everything the library
  stores. It opens no connection.
- `p2party/room-words` and `p2party/contact-verifier` — the room words list
  and the contact signature verifier, each on its own.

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

`purgeIdentity()` deletes the stored identity: its signing key and the record
of how it was made. `purge()` deletes everything the library stores on the
origin: the identity and its database, the rooms kept for a reload, the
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
0.24.0 or later, or with its pre-releases from 0.24.0-room.7 (schema 27), an
older SDK cannot open it: the browser
refuses to open a database at a lower version, so that SDK's identity calls
fail. The identity is not lost, but it is unreadable until the newer SDK runs
again.

## Package artifacts and WASM

The package exports:

- `p2party` — browser ESM/CJS root with declarations;
- `p2party/room`, `p2party/room-words`, `p2party/room-testing` and
  `p2party/contact-verifier` — browser ESM with declarations;
- `p2party/session` — store-free ESM/CJS session API with declarations;
- `p2party/libcrypto.wasm` — the exact compiled cryptographic module;
- `p2party/libcrypto.provenance.json` — source/toolchain/digest provenance;
- `p2party/docs/getting-started.md`, `p2party/docs/session-api.md`,
  `p2party/docs/room-api.md`, `p2party/docs/one-room.md`,
  `p2party/docs/wire-format.md`, `p2party/docs/references.md` and
  `p2party/docs/protocol-v4-security.md` — installed developer and
  threat-model documentation;
- `p2party/examples/standalone-e2ee.ts` — a runnable source-checkout and
  installed-package session example;
- `p2party/THIRD_PARTY_NOTICES.md`; and
- `p2party/package.json`.

The tarball also contains the UMD browser build and the generated database
worker. The root bundle embeds the worker source; package consumers do not
construct its URL.

The browser root fetches the exact versioned CDN WASM under a build-pinned
SHA-512 Subresource Integrity value. JavaScript and WASM are one release unit:
never pair this JavaScript with another release's WASM. Self-hosting those
bytes, and passing them directly to `p2party/session`, are both covered in the
[README](../README.md#local-self-hosted-or-release-pinned-wasm).
