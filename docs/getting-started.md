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

## Back up and restore your identity

`@p2party/session/identity` keeps the account identity in IndexedDB, in a database that holds nothing else. The account secret stays on the device. Ed25519 is the default. ML-DSA-65 and SLH-DSA-SHA2-192s use a native signing provider. Record the algorithm, recovery phrase and optional password. Choosing a different algorithm produces a different contact.

```ts
import { p2party } from "@p2party/session/identity";

p2party.setContactSignatureProvider(
  () => import("@p2party/ledger-client/crypto"),
);
const { mnemonic, publicKey } = await p2party.createRecoverableIdentity({
  signingSuite: "ML-DSA-65",
});
// On the other device, configure the same provider before restoring.
await p2party.restoreIdentityFromMnemonic(mnemonic, undefined, "ML-DSA-65");
```

The room’s ML-KEM key agreement and the account’s signature serve different purposes. The application can retire an identity algorithm using `setAllowedIdentitySigningSuites` from `@p2party/session/identity`. The separate blind-store protocol has its own credentials. [Session authentication and proof sizes](session-api.md#contact-signing-algorithms)

```ts
// Can the identity in use be backed up at all?
const status = await p2party.getIdentityBackupStatus();
// status.derivation === "mnemonic" -> a phrase restores it
// status.derivation === "random"   -> nothing can; it can only be replaced
// status.derivation === null       -> unknown: no identity is stored yet, or
//                                     one whose provenance was never recorded.
//                                     Treat it as having no backup.

if (status.derivation !== "mnemonic") {
  // Replaces the identity in use and hands back the only copy of the phrase.
  const { mnemonic, publicKey } = await p2party.createRecoverableIdentity({
    strength: 256, // 24 words; 128 gives 12. Default 256.
    // password: folded into the derivation, and just as unrecoverable.
  });

  // Show it once, in the UI. Never log it: console output is storage, and
  // devtools, extensions and webview log shippers all keep it.
  showRecoveryPhraseOnce(mnemonic);
  console.log("recoverable identity", publicKey);
}
```

On another device, store the identity a phrase encodes:

```ts
try {
  const { publicKey } = await p2party.restoreIdentityFromMnemonic(
    typedPhrase,
    password, // omit unless one was used at creation
  );
  console.log("restored", publicKey);
} catch (error) {
  if (error instanceof p2party.InvalidRecoveryPhraseError) {
    // A typo. Nothing was replaced, so keep the form open and let the user
    // fix it.
  }
}
```

**What the phrase is.** 12 to 48 words from the shared wordlist, checksummed
with SHA-512 and stretched by argon2id — salted with the optional password —
into the recovery root. Ed25519 uses this seed directly. The PQ suites derive independent native seeds with HKDF-SHA-512 under a suite-specific label. It borrows the BIP-39 English words and nothing else, so
no BIP-39 wallet can restore one of these identities —
[docs/references.md](references.md) has the exact differences. The
derivation runs one way: an identity can be _created_ from a phrase, never
exported to one.

**Existing identities cannot be exported.** Every identity the SDK generated
before these calls comes from a random seed, so no phrase describes it. A newly generated one is recorded as
`"random"`; one that predates the record, or whose record no longer binds to
the stored key, reads `null`. Both mean the same thing to an app, and reporting
it is the point: say the identity has no backup instead of offering one that
cannot exist. The only route to a recoverable identity is
`createRecoverableIdentity()`, which _replaces_ the current one: contacts see a
new identity key for this device and their clients flag the change, exactly as
they would after a purge.

**The phrase is shown once and stored nowhere.** Neither the SDK nor its
storage keeps a copy, by design — a phrase at rest is the identity at rest — so
an app that drops it before the user has written it down has lost the backup.
The password is not stored or checked either: restoring with a different one
silently derives a different identity.

**What restoring does.** It replaces the stored signing key and records that
the new key came from a phrase. An invalid phrase rejects with `InvalidRecoveryPhraseError` before
anything is written.

While a phrase is being typed, `validateMnemonicWords(words)` is synchronous
and names the first word that is not in the wordlist.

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
and WASM are one release unit: never pair them across versions.

## Local, self-hosted, or release-pinned WASM

In a browser, `@p2party/crypto` fetches the WASM of its own version from the
CDN by default. Before it instantiates the bytes, the loader computes their
SHA-512 and compares it with the build-pinned digest, on every runtime. The
request also carries that digest as its SRI `integrity` value, which browsers
enforce and Bun ignores. A self-hosted app can point the loader at the same
release bytes before its first identity call:

```ts
import { setWasmSourceUrl } from "@p2party/crypto";

setWasmSourceUrl(
  new URL("/vendor/p2party/libcrypto.wasm", window.location.href),
);
```

`setWasmSourceUrl()` accepts:

- an `https:` URL on any host;
- a URL on the page's own origin, under any scheme. The Capacitor iOS shell
  serves its page from `capacitor://localhost`, so the example above works
  there too;
- a plain `http:` URL only on a loopback host: `localhost`, `127.0.0.0/8` or
  `[::1]`.

It throws a `TypeError` for anything else, including every `data:`, `blob:`,
`javascript:` and `file:` URL. Node and Bun have no page origin, so there only
`https:` and loopback `http:` sources are accepted. Whatever the source, bytes
whose SHA-512 differs from the pinned digest are refused before instantiation.

### Get the WASM and check it

The release tarball of `@p2party/crypto` carries both files, and the package
exports them, so no network fetch is needed to obtain either:

```sh
tar -xzf p2party-crypto-0.1.2.tgz
ls package/lib/libcrypto.wasm package/lib/libcrypto.provenance.json
# already installed? the subpaths resolve straight out of node_modules:
node -p "require.resolve('@p2party/crypto/libcrypto.wasm')"
node -p "require.resolve('@p2party/crypto/libcrypto.provenance.json')"
```

A release also puts its cryptographic module on the CDN under an immutable,
versioned path, so a URL names exactly one build and is safe to cache forever:

```sh
curl --compressed -O "https://cdn.p2party.com/crypto@0.1.2/libcrypto.wasm"
```

Use `lib/libcrypto.provenance.json` from the same release's tarball to check
it.

The CDN stores every object gzipped; the WASM keeps `Content-Type:
application/wasm` and uses `Content-Encoding: gzip`. Browsers decode it before
SRI verification, and `curl --compressed` saves those same decoded bytes for
the checks below. The upload reads the checked release tarball, never a fresh
build, and never overwrites a published object whose content differs.

Check what you downloaded before you serve it. The SHA-512 digest and its SRI encoding
appear in the provenance file.

```sh
shasum -a 512 libcrypto.wasm
openssl dgst -sha512 -binary libcrypto.wasm | openssl base64 -A
```

Compare them against `libcrypto.provenance.json`, which records the same
`sha512` and `sri` for the release bytes. The maintainer uploads the CDN
objects from the checked tarball and runs `npm run verify:cdn -w
@p2party/crypto`, which fetches each one back and compares the bytes.

Serve the file yourself and point the browser root at it with
`setWasmSourceUrl()` above, or hand the bytes straight to `@p2party/session`.
Self-hosting is the path that works today for every version, published or not.

On Node and Bun, `@p2party/session` needs none of this: it reads the WASM from
the installed package and checks it against the same pinned SHA-512, so an
offline or air-gapped install works with no configuration and no network call.
Supply `wasmBinary` only to override that — bytes you host, embed, or verify
yourself:

```ts
import { readFile } from "node:fs/promises";
import { generateSessionIdentity } from "@p2party/session";

const wasmBinary = await readFile("/opt/p2party/libcrypto.wasm");
const identity = await generateSessionIdentity({ wasmBinary });
```

`@p2party/crypto` also exports `@p2party/crypto/libcrypto.provenance.json`,
recording the libsodium and mlkem-native commits, the Emscripten release, and
the artifact's digests. The package's JavaScript and WASM are one release
unit; never pair its JavaScript with a module from another version.

The release check of `@p2party/session` makes an identity in Node from the
packed packages, once with explicit bytes and once with no arguments at all,
with the network shut and `fetch` stubbed to throw, so a silent CDN fallback
fails the release rather than surfacing later as a broken offline install.
