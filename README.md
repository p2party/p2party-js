<p align="center">
  <a href="https://p2party.com">
    <img src="docs/assets/p2party-cat.svg" width="180" alt="p2party cat logo">
  </a>
</p>

# p2party

The p2party SDK is three things and nothing else:

- **`p2party`**: the account identity this browser keeps in IndexedDB, its
  recovery phrase, and the purges that delete it and everything else the
  library stores. It opens no connection.
- **`p2party/room`**: rooms kept by their members, entered by an invitation
  link or by two words and a PIN at a door a member holds.
- **`p2party/session`**: the protocol-v4 handshake, Double Ratchet and message
  cryptography on their own, for any transport.

Two small helpers ship beside them: `p2party/room-words` (the room words
list) and `p2party/contact-verifier` (the contact signature verifier). The
named rooms of 0.23.0, with their WebRTC mesh, Redux store, durable outbox and
the main entry's connection, message and address-book calls, are removed in
0.24.0.

Apache-2.0 · [License](LICENSE.md) · [Getting started](docs/getting-started.md) ·
[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Rooms use signaling protocol **8** and peer wire protocol **4**. The signaling server's door release refuses protocol 7, which the named rooms used.
[Web client](https://p2party.com) · [Web client source](https://github.com/p2party/p2party.com) · [Signaling server source](https://github.com/p2party/p2party-server) · [Signaling health](https://signaling.p2party.com/health) · [Release verification](docs/e2e/README.md)

Independent security review remains open. [Release notes](CHANGELOG.md) · [Roadmap](ROADMAP.md)

The P2Party testnet is a public network for valueless native transfers. Its
first funded unit was spent with ML-DSA-65 by ethers at height 2 and with
SLH-DSA-SHA2-192s by viem at height 3. One validator recorded both
receipts. Existing wallets can stay offline through the upgrade at height 4
and use the same backup for their next payment. Rooms work independently of the ledger.
[Verify both public receipts](docs/testnet-1.md#verify-the-first-public-transfers)

Applications with a peer-coordinated group can send attachments and voice recordings using the same padded file cells and streaming SHA-512 as `p2party/room`. [Files over an existing group connection](docs/session-api.md#files-over-an-existing-group-connection)

Peer-hosted groups can encrypt each message end to end with `createGroupEnvelopes` from `p2party/room`. Each recipient gets a fresh X25519 + ML-KEM-1024 + HQC-5 secret for every message under a single-use prekey it advertised, so a forwarding member that is not a recipient cannot read what it relays. The envelope provides confidentiality and binds each capsule to the sender digest, the recipient, the prekey's generation and identifier and the message ID. It does not authenticate the sender or the body: sign the plaintext and verify that signature after opening, before using the data. Detecting a truncated multi-part message is also the caller's job, for example with a hash of the whole object. A relay that knows a recipient's public prekeys can spend them with bogus capsules; that amounts to dropping the messages, and the caller's re-seal path recovers. [Group envelopes](docs/room-api.md#end-to-end-group-envelopes)

**SDK 0.24.1.** In `p2party/room` a member holds the door on a signaling server that speaks protocol 8, which keeps that member's socket and never the member list, and an arrival types two words and a PIN to be admitted by the room. Every text and file is sealed for one recipient alone, and every file chunk is checked against its author's signed root. A browser that reached the door's operator for a room may use that operator's address lookup when the person agreed to it (`confirmContactedLookup`), so a phone on a mobile network reaches a computer behind NAT. The identity database is at schema 27: opening it keeps the identity, and an SDK before 0.24 can no longer open it. [Release notes](CHANGELOG.md) · [Room API](docs/room-api.md) · [Design and wire](docs/one-room.md)

## What is shipped

- `p2party/room`: rooms kept by their members, entered by an invitation link
  or by two words and a PIN at a door a member holds on a signaling server
  (protocol 8). Every text and file is sealed for one recipient. See
  [Room API](docs/room-api.md) and [design and wire](docs/one-room.md).
- Each logical outgoing message or file spends one freshly confirmed ML-KEM-1024 and HQC-5 exchange per recipient. The combined exchange is a p2party research construction. [Protocol and local measurements](docs/session-api.md#confirmed-messages-and-room-controls)
- `p2party/session` exposes the handshake, the per-peer
  [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) and
  the message cryptography without IndexedDB, WebRTC, signaling, `window`, or
  `localStorage`. Three chained key-confirmation messages complete its
  handshake.
- Message data travels in fixed 65,490-byte protocol-v4 frames.
- `p2party` keeps the account identity in IndexedDB. An identity created from
  a recovery phrase can be restored on another device: 12 to 48 words drawn
  from the
  [BIP-39 English wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/bip-0039-wordlists.md),
  checksummed with SHA-512 and stretched with Argon2id. Save the signing
  algorithm alongside the phrase and optional password. The derivation runs
  one way, so a randomly generated identity cannot be exported. See
  [Back up and restore your identity](#back-up-and-restore-your-identity).

A private group uses the SDK’s MLKEM768-X25519 hybrid KEM to introduce a guest. Ed25519 authenticates the peer. See the [deployed handshake and native HQC comparison](examples/browser-rendezvous/README.md#which-algorithms-protect-the-introduction).

From **Start a blind chat** on the homepage, send one private invitation using the hosted pair or supply two store addresses. The SDK checks both signed profiles and lets the browsers join in either order. Local encrypted exchanges with delayed joins passed in Chromium, Firefox and WebKit. Two Chromium browsers using separate durable stores exchanged verified messages in **815–920 ms** across four local runs with the compact profile. Each store scan fell from 1,380,336 bytes to **141,296 bytes** per peer. At a simulated 20 Mbit/s, the 145 ms schedule missed read deadlines. A 500 ms interval passed. [Open a blind chat](https://p2party.com/blind-chat/) · [Run the one-tab trial](https://p2party.com/blind-chat/demo/) · [Timing study, earlier research and limits](examples/browser-rendezvous/compact-profile.md)

The separate local two-store prototype offers an experimental append
schedule for slower reads. Its study includes paired timings and the
configuration for both clients and stores. [Two-store timing study](docs/rendezvous-latency-2026-09/slot-order-study.md)

## Install

The tagged GitHub release provides the checked 0.24.1 archive.
[Archive and SHA-512 checksum](https://github.com/p2party/p2party-js/releases/tag/v0.24.1)

```sh
npm install https://github.com/p2party/p2party-js/releases/download/v0.24.1/p2party-0.24.1.tgz
```

Download the archive and its companion checksum from the GitHub release to
verify a local copy before installation. These commands run in the download
directory.

```sh
shasum -a 512 -c p2party-0.24.1.tgz.sha512
npm install ./p2party-0.24.1.tgz
```

The archive includes its WebAssembly cryptography and database worker.
The maintainer publishes to the npm registry separately. When that version
is available, compare its registry integrity with the SHA-512 digest of the
verified archive. A matching digest identifies the same bytes.

```sh
npm view p2party@0.24.1 dist.integrity
openssl dgst -sha512 -binary p2party-0.24.1.tgz | openssl base64 -A
```

The registry value prefixes the Base64 digest with `sha512-`.

To build the artifact yourself instead, see
[Building from source](CONTRIBUTING.md#building-from-source). That path needs an
exact toolchain (Node 26, Emscripten 7.0.1, pinned submodules), because the
release build reproduces the pinned WASM and refuses to emit an artifact it
cannot attest.

## Choose your integration

**`p2party/room`** — rooms kept by their members. It owns the links, the
door, the encryption and the files; you own the UI and the services it calls.
See [docs/room-api.md](docs/room-api.md).

**`p2party/session`** — the cryptography alone, for Node, Bun, native shells or
a custom network. It owns the handshake, the ratchet, uniform encrypted
envelopes and snapshots. **You own the transport**, including message-delimited
framing, peer-key trust and storage — see
[docs/session-api.md](docs/session-api.md).

**`p2party/session` + `p2party/libcrypto.wasm`** — the same, with the exact
release-built cryptographic module loaded from bytes you supply, for offline or
integrity-pinned deployments.

Deeper guides:

- [Getting started](docs/getting-started.md) — the entry points, identity and purge
- [Wire format](docs/wire-format.md) — frame layouts and the handshake ladder
- [Store-free session API](docs/session-api.md) — the `p2party/session` contract
- [Protocol-v4 security boundary](docs/protocol-v4-security.md) — what is and
  is not a guarantee
- [References](docs/references.md) — standards, papers and related projects
- [Roadmap](ROADMAP.md) — what is next, and the open problems it depends on

## Wire format

Fixed 65,490-byte cells, a 65-byte receipt frame, and outer frame tags that make
an application cell, a decoy and a post-quantum healing record indistinguishable
by size. Byte layouts, the handshake ladder and the healing exchange are in
[docs/wire-format.md](docs/wire-format.md).

## Back up and restore your identity

`p2party` keeps the account identity in IndexedDB, in a database that holds nothing else. The account secret stays on the device. Ed25519 is the default. ML-DSA-65 and SLH-DSA-SHA2-192s use a native signing provider. Record the algorithm, recovery phrase and optional password. Choosing a different algorithm produces a different contact.

```ts
p2party.setContactSignatureProvider(
  () => import("@p2party/ledger-client/crypto"),
);
const { mnemonic, publicKey } = await p2party.createRecoverableIdentity({
  signingSuite: "ML-DSA-65",
});
// On the other device, configure the same provider before restoring.
await p2party.restoreIdentityFromMnemonic(mnemonic, undefined, "ML-DSA-65");
```

The room’s ML-KEM key agreement and the account’s signature serve different purposes. The application can retire an identity algorithm using `setAllowedIdentitySigningSuites` on its SDK entry point. The separate blind-store protocol has its own credentials. [Session authentication and proof sizes](docs/session-api.md#contact-signing-algorithms)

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
[docs/references.md](docs/references.md) has the exact differences. The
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

## Cryptography without WebRTC

`p2party/session` is the same protocol-v4 cryptography with no
IndexedDB, no WebRTC, no signaling, no `window` and no `localStorage` — for
Node, Bun, a native shell, a CLI, or any transport you already have.

Nothing to configure. The WASM loads from the installed package, so this runs
offline:

```ts
import { generateSessionIdentity } from "p2party/session";

const identity = await generateSessionIdentity();
```

### Two peers, both sides

The session needs one thing from you: a transport. `send` hands off a message,
`recv` resolves with the next one. Whole messages, in order, no partial reads —
a WebSocket, a TCP socket with length prefixes, or a queue all qualify. An
in-memory pipe is enough to run both peers in one process:

```ts
// One one-way pipe. Two of these make a full-duplex transport.
const makeLink = () => {
  const queued: Uint8Array[] = [];
  const waiters: Array<(bytes: Uint8Array) => void> = [];
  return {
    send(bytes: Uint8Array) {
      const owned = Uint8Array.from(bytes); // copy: the caller reuses buffers
      const waiter = waiters.shift();
      if (waiter) waiter(owned);
      else queued.push(owned);
    },
    recv(): Promise<Uint8Array> {
      const bytes = queued.shift();
      return bytes
        ? Promise.resolve(bytes)
        : new Promise((resolve) => waiters.push(resolve));
    },
  };
};
```

Alice and Bob each generate a long-term identity, exchange Ed25519 public keys
out of band, agree on a channel binding, and hand the session two byte pipes.
Nothing below is elided — this is the whole setup:

```ts
import { createSession, generateSessionIdentity } from "p2party/session";

// 1. Long-term identities. Persist these; they are who each peer *is*.
const aliceIdentity = await generateSessionIdentity();
const bobIdentity = await generateSessionIdentity();

// 2. Trust. Each side must already know the other's Ed25519 public key —
//    pinned from a previous session, read off a QR code, or explicitly
//    TOFU-accepted. The session never decides this for you.
const alicePublicKey = aliceIdentity.ed25519PublicKey;
const bobPublicKey = bobIdentity.ed25519PublicKey;

// 3. Channel binding, identical on both sides but with the fingerprints
//    swapped. Bound into the handshake transcript so a relay cannot sit in
//    the middle and swap sides.
const channelId = crypto.getRandomValues(new Uint8Array(16));
const aliceFingerprint = crypto.getRandomValues(new Uint8Array(32));
const bobFingerprint = crypto.getRandomValues(new Uint8Array(32));

// 4. Two one-way pipes. Replace these with your socket, WebSocket, pipe or
//    queue — anything that delivers whole messages, in order.
const aliceToBob = makeLink();
const bobToAlice = makeLink();

// 5. Handshake. Both sides run concurrently: the flights are interactive, so
//    awaiting one before starting the other deadlocks.
const [alice, bob] = await Promise.all([
  createSession({
    role: "initiator",
    identity: aliceIdentity,
    peerIdentityEd25519PublicKey: bobPublicKey,
    channel: {
      channelId,
      localFingerprint: aliceFingerprint,
      remoteFingerprint: bobFingerprint,
    },
    transport: { send: aliceToBob.send, recv: bobToAlice.recv },
    mode: "nopin",
  }),
  createSession({
    role: "responder",
    identity: bobIdentity,
    peerIdentityEd25519PublicKey: alicePublicKey,
    channel: {
      channelId,
      localFingerprint: bobFingerprint,
      remoteFingerprint: aliceFingerprint,
    },
    transport: { send: bobToAlice.send, recv: aliceToBob.recv },
    mode: "nopin",
  }),
]);
```

For a PIN-authenticated session, both sides pass `mode: "pin"` with identical
`pin` bytes instead.

### What goes over the wire

```ts
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const sealed = await alice.encrypt(encoder.encode("hello bob"));

// sealed.protocolVersion === 4
// sealed.root   -> 64-byte SHA-512 Merkle root, authenticated as AEAD
//                  additional data (decrypt() rejects any other length)
// sealed.frames -> [Uint8Array(65490)]  one uniform cell; a 9-byte message and
//                  a 60 KiB message produce byte-identical frame sizes.
//                  Each frame is:
//                    type(1) | DH pubkey(32) | N(8) | PN(8) | PQ epoch(8) |
//                    nonce(12) | ciphertext(65405) | Poly1305 tag(16)
//                  Only the 69-byte header is readable, and it is not secret.
//                  Its first 57 bytes follow the 64-byte root in the AEAD
//                  additional data; the 12-byte nonce is the AEAD nonce.
//                  Everything else is indistinguishable from random to
//                  anyone without the message key.

// Hand sealed.frames to your transport verbatim. It must delimit records
// itself — the session returns opaque bytes, not a framed stream.
const opened = await bob.decrypt(sealed);
console.log(decoder.decode(opened)); // "hello bob"

// Either side may speak first, and simultaneous first sends are fine: the
// handshake primes both ratchet directions.
const reply = await bob.encrypt(encoder.encode("hi alice"));
console.log(decoder.decode(await alice.decrypt(reply))); // "hi alice"
```

Each logical message consumes one ratchet step, and `decrypt()` opens it at
most once. Tampered frames are rejected. A repeat of an opened message raises
`SessionReplayError` while its chain is the current receiving chain or one of
the 256 most recently superseded ones, and fails authentication after that.
Out-of-order arrival is tolerated within a bounded skipped-key window.

### Suspend and resume

```ts
import { restoreSession } from "p2party/session";

const snapshot = await alice.serialize(); // plaintext secret — encrypt at rest
await alice.destroy();

const restored = await restoreSession(snapshot);

// Same ratchet, same counters. Bob notices nothing.
const later = await bob.encrypt(encoder.encode("still there?"));
console.log(decoder.decode(await restored.decrypt(later))); // "still there?"

snapshot.fill(0);
```

Run the complete two-party script — including the sparse post-quantum healing
exchange — from a checkout:

```sh
bun run examples/standalone-e2ee.ts
```

[`examples/standalone-e2ee.ts`](examples/standalone-e2ee.ts) is also shipped
inside the package, and includes the `makeLink()` helper used above.

Four things stay yours, because no library can decide them for you:

| You own               | Because                                                                                              |
| --------------------- | ---------------------------------------------------------------------------------------------------- |
| Peer-key trust        | `peerIdentityEd25519PublicKey` must be pinned or explicitly TOFU-accepted; the session never guesses |
| Message framing       | `encrypt()` returns opaque frames — your transport must delimit and length-check records itself      |
| Snapshot storage      | `serialize()` is plaintext secret material: encrypt at rest, and protect against rollback            |
| The `channel` binding | A channel id and two endpoint fingerprints, bound into the transcript so a relay cannot swap sides   |

Outside WebRTC there are no DTLS fingerprints to bind, so derive the channel
binding from whatever your transport authenticates — a TLS exporter, a session
id, or random bytes both sides agree on out of band. The full contract, the
envelope codec and the sparse-PQ healing hooks are in
[docs/session-api.md](docs/session-api.md).

## Running the operations one at a time

`createSession()` is the batteries-included path. Every step it takes is
also a public call, so you can drive the protocol yourself.

**The ratchet, step by step.** A `P2PartySession` exposes each operation
individually rather than only a send/receive loop:

| Call                                         | What it does                                               |
| -------------------------------------------- | ---------------------------------------------------------- |
| `encrypt` / `decrypt`                        | One ratchet step per logical message                       |
| `serialize` / `restoreSession`               | Snapshot and resume the exact ratchet state                |
| `prepareHealing`                             | Start a post-quantum epoch when one is due                 |
| `acceptControlFrame`                         | Process an inbound OFFER / ADVANCE / ACK, return the reply |
| `pendingControl`                             | Re-emit the exact frame for a dropped flight               |
| `pqEpoch`, `healingInProgress`, `canEncrypt` | Inspect live state                                         |
| `destroy`                                    | Wipe key material                                          |

**Driving the ratchet by hand.** `p2party/session` owns no transport and
therefore no scheduler, which is why it hands you the steps instead.

Each `encrypt()` advances the ratchet one step either way. A complete healing
exchange, both sides:

```ts
// The ratchet advances per message, and you can watch it do so.
console.log(alice.pqEpoch); // 0n before any healing exchange

// Healing is due after 64 messages or 24 hours, and only on your turn.
// prepareHealing() returns { frame: null } when it is neither.
const offer = await alice.prepareHealing();

if (offer.frame) {
  // THE RULE: persist before the frame leaves. A crash after sending but
  // before persisting loses the ephemeral KEM secret, and the two sides then
  // disagree about the epoch. That is a dead session, not a slow one.
  await alice.serialize();
  const advance = await bob.acceptControlFrame(offer.frame); // OFFER  -> ADVANCE

  await bob.serialize();
  const ack = await alice.acceptControlFrame(advance.frame!); // ADVANCE -> ACK

  await alice.serialize();
  await bob.acceptControlFrame(ack.frame!); // ACK -> done

  console.log(alice.pqEpoch, bob.pqEpoch); // 1n 1n
}

// If a flight is dropped, re-send the exact same bytes. Do not call
// prepareHealing() again — fresh randomness forks the exchange.
const retry = await alice.pendingControl();
if (retry) transport.send(retry);
```

`healingInProgress` is true while an exchange is open, and application traffic
is blocked until it closes. That is deliberate: a message encrypted under an
ambiguous epoch is worse than a message delayed by one round trip.

Every `serialize()` above sits **before** its send, and that ordering is the
whole contract. `requiresPersistBeforeSend` on the returned
`SessionControlOutput` tells you when a durable write is genuinely required, so
you can skip the disk hit on an exact duplicate response.

[`examples/standalone-e2ee.ts`](examples/standalone-e2ee.ts) runs this end to
end, including the 64 messages that make an exchange due.

The lower-level primitives — X25519, HKDF-SHA512, ML-KEM, CPace, the Merkle
tree, the raw ratchet — are deliberately _not_ exported. They are easy to
combine into something that looks right and is not, and the whole point of the
package is that the combination has been done once, carefully. If you need
those, use [libsodium](https://github.com/jedisct1/libsodium) and
[mlkem-native](https://github.com/pq-code-package/mlkem-native) directly, which
is what this package compiles.

## No build step: a script tag and the CDN

The script below loads the version built from this source. Until its release tag
has published the CDN objects, use the generated local bundle and self-hosted
WASM for that version.

A release publishes its browser bundle, its database worker and its
cryptographic module as immutable, versioned CDN objects. The version is in the
path, so a URL names exactly one build and is safe to cache forever. Drop the
script in and `window.p2party` is there — no npm, no bundler, no build:

```html
<!doctype html>
<meta charset="utf-8" />
<title>p2party in one file</title>

<script
  src="https://cdn.p2party.com/@0.24.1/p2party.min.js"
  integrity="sha512-YDIwCY1pyxPJ9ETsSqiJTuId/8pzYcbLnshIEykAk7F0uXTObzZdONU85lJSdxoQY7uNyZGSiCnaqgpN8lQGvQ=="
  crossorigin="anonymous"
></script>

<script type="module">
  // The bundle embeds its worker and fetches its own WASM from the same
  // versioned path, under a build-pinned SHA-512 SRI.
  const { publicKey, derivation } = await p2party.getIdentityBackupStatus();
  document.body.textContent = publicKey
    ? `This browser keeps ${publicKey} (${derivation ?? "no backup"}).`
    : "This browser keeps no p2party identity.";
</script>
```

Open that file and it says which identity this browser keeps.

The three published objects:

```text
https://cdn.p2party.com/@<version>/p2party.min.js  UMD bundle -> window.p2party
https://cdn.p2party.com/@<version>/db.worker.js    IndexedDB/OPFS worker
https://cdn.p2party.com/@<version>/libcrypto.wasm  the cryptographic module
```

The `integrity` value above is this release's bundle, and the release build
fails if the README and the built artifact ever disagree — so it is safe to
copy verbatim. The worker, if you host it yourself, is
`integrity=sha512-2z3i9MNFapsYdLx93C5p/3mXN1gMgZoMP9/X4UPBWPvbMTiiKfdLH2ZpQmJqsYhUB1fFfxhROuEVzazTj5WHTQ==`.

The WASM is integrity-checked whether or not you pin the script: that hash is
compiled into the bundle and cannot be turned off.

## Local, self-hosted, or release-pinned WASM

The browser root fetches the exact versioned CDN WASM by default. Before it
instantiates the bytes, the loader computes their SHA-512 and compares it with
the build-pinned digest, on every runtime. The request also carries that digest
as its SRI `integrity` value, which browsers enforce and Bun ignores. A
self-hosted app can point the loader at the same release bytes before its
first identity call:

```ts
import p2party from "p2party";

p2party.setWasmSourceUrl(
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

The npm tarball is the copy that always exists. It carries both files, and the
package exports them, so no network fetch is needed to obtain either:

```sh
npm pack p2party && tar -xzf p2party-*.tgz
ls package/lib/libcrypto.wasm package/lib/libcrypto.provenance.json
# already installed? the subpaths resolve straight out of node_modules:
node -p "require.resolve('p2party/libcrypto.wasm')"
node -p "require.resolve('p2party/libcrypto.provenance.json')"
```

A published release also mirrors its cryptographic module to the CDN under an
immutable, versioned path, so a URL names exactly one build and is safe to
cache forever:

```sh
curl --compressed -O "https://cdn.p2party.com/@$(npm view p2party version)/libcrypto.wasm"
```

The CDN carries `p2party.min.js`, `db.worker.js` and `libcrypto.wasm`.
Use `lib/libcrypto.provenance.json` from the matching npm tarball to check the
WASM. The command above selects the published npm version.

New CDN uploads gzip all three objects; WASM keeps `Content-Type:
application/wasm` and uses `Content-Encoding: gzip`. Browsers decode it before
SRI verification, and `curl --compressed` saves those same decoded bytes for
the checks below. Existing raw WASM objects remain untouched when their decoded
content matches; enabling compression never overwrites a published version.
Upload preparation compresses the validated artifacts already in `lib/`; it
does not replace them from a local development crypto build.

Check what you downloaded before you serve it. The SHA-512 digest and its SRI encoding
appear in the provenance file.

```sh
shasum -a 512 libcrypto.wasm
openssl dgst -sha512 -binary libcrypto.wasm | openssl base64 -A
```

Compare them against `libcrypto.provenance.json`, which records the same
`sha512` and `sri` for the release bytes. The maintainer uploads the CDN
objects from the checked tarball and runs `npm run verify:cdn` against the
versioned public WASM.

Serve the file yourself and point the browser root at it with
`setWasmSourceUrl()` above, or hand the bytes straight to `p2party/session`.
Self-hosting is the path that works today for every version, published or not.

On Node and Bun, `p2party/session` needs none of this: it reads the WASM from
the installed package and checks it against the same pinned SHA-512, so an
offline or air-gapped install works with no configuration and no network call.
Supply `wasmBinary` only to override that — bytes you host, embed, or verify
yourself:

```ts
import { readFile } from "node:fs/promises";
import { generateSessionIdentity } from "p2party/session";

const wasmBinary = await readFile("/opt/p2party/libcrypto.wasm");
const identity = await generateSessionIdentity({ wasmBinary });
```

The package also exports `p2party/libcrypto.provenance.json`, recording the
libsodium and mlkem-native commits, the Emscripten release, and the artifact's
digests. JavaScript and WASM are one release unit; never pair this release's
JavaScript with an older module.

The release gate runs packaged identity generation through both Node ESM and
CommonJS, once with explicit bytes and once with no arguments at all — the
second pass with `fetch` stubbed to throw, so a silent CDN fallback fails the
release rather than surfacing later as a broken offline install.

## Development

The reproducible release toolchain is Node 26.13.1, npm 12.2.3, Bun 1.4.5,
Emscripten 7.0.1, and the repository's pinned libsodium source object. npm and
`package-lock.json` are the dependency authority; Bun is the test runner.

```sh
git clone --recurse-submodules https://github.com/p2party/p2party-js.git
cd p2party-js
git -C libsodium fetch --depth=1 origin 05de1ce8088d4281a6264800070baf4ddf17b6a4
npm ci
npm run predist
npm run check
```

### Source layout

The sources are in layers, and each imports only the ones under it:
`src/crypto` and `src/protocol`, then `src/session`, then `src/net` and
`src/rendezvous`, then `src/rooms`. `src/entries` holds the package entry
points. The rendezvous store server is in `server/store`, out of reach of
every client entry. `npm run lint` refuses an import that points up.
[Source layers](docs/layers.md)

`npm run release:pack` is the only supported package build. It rebuilds and
validates the cryptographic artifacts in a fresh staging tree, checks the
vendored source digests and provenance, enforces the tarball allowlist, and
produces `p2party-<version>.tgz`. Direct source-tree publication is refused.

The maintainer checks the release locally and publishes the tarball and its
SHA-512 checksum with the matching Git tag. CDN assets come from that tarball.
The maintainer handles npm publication separately.

## Built on

Cryptography, compiled into the shipped `libcrypto.wasm`:

| Component                                                                                     | Provides                                                         |
| --------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| [libsodium](https://github.com/jedisct1/libsodium)                                            | X25519, Ed25519, ChaCha20-Poly1305, BLAKE2b, HKDF-SHA512, Argon2 |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native)                               | ML-KEM-512/768/1024                                              |
| [Emscripten](https://emscripten.org/)                                                         | Compiles both to the pinned WebAssembly module                   |
| [BIP-39 wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/bip-0039-wordlists.md) | The recovery-phrase encoding                                     |

Standards the wire format implements:

| Standard                                                                                                          | Where it appears                                |
| ----------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)                                                             | ML-KEM bootstrap and healing epochs             |
| [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html)                                                           | ChaCha20-Poly1305 for every chunk frame         |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)                                                           | HKDF root and chain-key derivation              |
| [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html)                                                           | X25519 for 3DH and the ratchet DH turns         |
| [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)                                                           | Ed25519 identities and cross-signatures         |
| [draft-irtf-cfrg-cpace-21](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21)                        | The PIN-room balanced PAKE                      |
| [RFC 8831](https://datatracker.ietf.org/doc/html/rfc8831) / [8832](https://datatracker.ietf.org/doc/html/rfc8832) | WebRTC data channels                            |
| [RFC 8122](https://datatracker.ietf.org/doc/html/rfc8122)                                                         | SDP DTLS fingerprints bound into the transcript |
| [RFC 9794](https://www.rfc-editor.org/rfc/rfc9794.html)                                                           | PQ/T hybrid terminology                         |

The design follows the [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/)
and [X3DH](https://signal.org/docs/specifications/x3dh/) specifications, and
sparse post-quantum healing is directly inspired by Signal's
[SPQR](https://signal.org/blog/spqr/) — a different construction, not a
reimplementation, and not independently analysed. Full citations, the papers
behind the design, and comparable projects are in
[docs/references.md](docs/references.md); what is deliberately still open is in
the [roadmap](ROADMAP.md).

## Security and licensing

Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).
Contributions are covered by [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md).

p2party is licensed under [Apache-2.0](LICENSE.md). Vendored and bundled
components retain their own terms; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
