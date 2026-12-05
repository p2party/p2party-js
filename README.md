<p align="center">
  <a href="https://p2party.com">
    <img src="docs/assets/p2party-cat.svg" width="180" alt="p2party cat logo">
  </a>
</p>

# p2party

From **Start a blind chat** on the homepage, send one private invitation using the hosted pair or supply two store addresses. The SDK checks both signed profiles and lets the browsers join in either order. Local encrypted exchanges with delayed joins passed in Chromium, Firefox and WebKit. Two Chromium browsers using separate durable stores exchanged verified messages in **815–920 ms** across four local runs with the compact profile. Each store scan fell from 1,380,336 bytes to **141,296 bytes** per peer. At a simulated 20 Mbit/s, the 145 ms schedule missed read deadlines. A 500 ms interval passed. [Open a blind chat](https://p2party.com/blind-chat/) · [Run the one-tab trial](https://p2party.com/blind-chat/demo/) · [Timing study, earlier research and limits](examples/browser-rendezvous/compact-profile.md)

Named rooms try direct WebRTC first. STUN can help peers discover a reachable address. When a room allows hosted TURN and a direct attempt fails, ordinary messages and files up to 1 MiB can use a short relay grant. [ICE connectivity checks](https://www.rfc-editor.org/rfc/rfc8445)

The SDK uses native typed-array codecs for room hashes and transfer identifiers. File metadata is encoded directly into its fixed-size frame. You can repeat the measurements on your own machine. [Codec benchmark](scripts/bench-wire-codecs.ts) · [Field note](https://p2party.com/blog/recovering-transfers-and-verifying-ledger-moves/#reading-a-signed-payment-without-wasting-a-copy)

Apache-2.0 · [License](LICENSE.md) · [Getting started](docs/getting-started.md) ·
[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

SDK **0.23.0** uses signaling protocol **7**, peer wire protocol **4**, and named room policy **2**. Upgrade the signaling server and clients together. The server verifies an account challenge and sees the room locator and participating identities. Current clients reject retired named invitations before connecting. Re-entering the same name and PIN words on two updated devices opens the same new room.
[Web client](https://p2party.com) · [Web client source](https://github.com/p2party/p2party.com) · [Signaling server source](https://github.com/p2party/p2party-server) · [Signaling health](https://signaling.p2party.com/health) · [Release verification](docs/e2e/README.md)

Contacts and blocks follow the authenticated contact key across routing changes. Old named rooms, their transfers and their saved cryptographic state belong to their original protocol epoch. A prepared current-format transfer can resume after sender reload. If deletion leaves a file on disk, the SDK reports it and can retry cleanup after restart. Independent security review remains open. [Release notes](CHANGELOG.md) · [Roadmap](ROADMAP.md)

Hazel is P2Party’s public testnet for valueless native transfers. Its
first funded unit was spent with ML-DSA-65 by ethers at height 2 and with
SLH-DSA-SHA2-192s by viem at height 3. One validator recorded both
receipts. Existing wallets can stay offline through the upgrade at height 4
and use the same backup for their next payment. Rooms work independently of the ledger.
[Verify both public receipts](docs/testnet-1.md#verify-the-first-public-transfers)

Applications with a peer-coordinated group can send attachments and voice recordings using the same padded file cells and streaming SHA-512 as named rooms. [Files over an existing group connection](docs/session-api.md#files-over-an-existing-group-connection)

Peer-hosted groups can encrypt each message end to end with `createGroupEnvelopes` from `p2party/session`. Each recipient gets a fresh X25519 + ML-KEM-1024 + HQC-5 secret for every message under a single-use prekey it advertised, so a forwarding member that is not a recipient cannot read what it relays. The envelope provides confidentiality and binds each capsule to the sender digest, the recipient, the prekey's generation and identifier and the message ID. It does not authenticate the sender or the body: sign the plaintext and verify that signature after opening, before using the data. Detecting a truncated multi-part message is also the caller's job, for example with a hash of the whole object. A relay that knows a recipient's public prekeys can spend them with bogus capsules; that amounts to dropping the messages, and the caller's re-seal path recovers. [Group envelopes](docs/session-api.md#end-to-end-group-envelopes)

**Pre-release 0.24.0-room.1** adds `p2party/room`, the room its members keep, and its words-and-PIN door: a member holds the door on a signaling server that speaks protocol 8, which keeps that member's socket and never the member list, and an arrival types two words and a PIN to be admitted by the room. Every text and file is sealed for one recipient alone, and every file chunk is checked against its author's signed root. The pre-release is not on npm; the stable install below stays 0.23.0. [Room API](docs/room-api.md) · [Design and wire](docs/one-room.md)

## What is shipped

- Named rooms use a WebRTC mesh. Each edge authenticates interactive 3DH and [ML-KEM-1024](https://csrc.nist.gov/pubs/fips/203/final). PIN rooms additionally authenticate with [CPace](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21).
- Each logical outgoing message or file spends one freshly confirmed ML-KEM-1024 and HQC-5 exchange per recipient. An active edge prepares the next exchange ahead of time. An authenticated retransmission of the original transfer can use its existing keys. The combined exchange is a p2party research construction. [Protocol and local measurements](docs/session-api.md#confirmed-messages-and-room-controls)
- Three chained key-confirmation messages complete the application-layer
  cryptographic handshake. An `RTCDataChannel` becoming `open` establishes the
  transport; it is not a substitute for that confirmation.
- Per-peer [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/)
  state protects messages after the handshake.
- Message data travels in fixed 65,490-byte protocol-v4 frames. Cryptographic
  overhead is absorbed inside that fixed cell budget; randomized padding and
  decoy slots can hide a message's exact payload length within its transfer.
- Each outbound message has its own transfer identity and data channel, a
  cancellable handle, authenticated receipts, selective retransmission, and
  reconnect and sender-reload recovery from a bounded durable outbox.
- Text and files up to the enforced 10 GiB application limit are supported.
  Browser builds use IndexedDB and, where available, OPFS for disk-backed large
  file receipt.
- Room capabilities have a compact 43-character base64url form, a versioned
  fragment invite, and an optional checksum-protected 24-word representation
  drawn from the
  [BIP-39 English wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/bip-0039-wordlists.md).
  The first word carries the version prefix `v5.`. The checksum uses SHA-512
  over the project’s domain and the capability. See
  [docs/references.md](docs/references.md).
- An identity created from a recovery phrase can be restored on another device:
  12 to 48 words drawn from the same wordlist, checksummed with SHA-512 and
  stretched with Argon2id. Save the signing algorithm alongside the phrase and optional password. The derivation runs one way, so
  a randomly generated identity cannot be exported — it can only be replaced by
  a recoverable one. See
  [Back up and restore your identity](#back-up-and-restore-your-identity).
- `p2party/session` exposes the cryptography without
  [Redux](https://redux-toolkit.js.org/), IndexedDB, WebRTC, signaling,
  `window`, or `localStorage`.

Immediate delivery over the existing signaling rendezvous is the shipped
default. Scheduled timing cover is also wired: a room policy may
pin a cadence, lane count, and frames per cell, and every edge in the room then
emits fixed-size cells on that schedule whether or not there is data to send.
Sparse post-quantum healing (the OFFER/ADVANCE/ACK epoch exchange) is likewise
live on the mesh path, with persistence before dispatch and application traffic
blocked while an epoch is in flight.

The public `connect()` path still rejects opaque and blind meeting points —
any `rendezvousMode` other than `legacy-signaling` — because that transport is
not wired. The private BitTorrent extension remains a research direction, not a
shipped property.

A private group uses the SDK’s MLKEM768-X25519 hybrid KEM to introduce a guest. Ed25519 authenticates the peer. See the [deployed handshake and native HQC comparison](examples/browser-rendezvous/README.md#which-algorithms-protect-the-introduction).

The separate local two-store prototype offers an experimental append
schedule for slower reads. Its study includes paired timings and the
configuration for both clients and stores. [Two-store timing study](docs/rendezvous-latency-2026-09/slot-order-study.md)

The current signaling operator can observe room membership, peer identities,
network metadata, and timing. Fixed message cells and in-transfer decoys do not
by themselves provide continuous traffic-analysis resistance.

### Meet using a room name and four words

Pass `{ hostedRelay: true }` to `joinNamedRoom` to try the room operator’s relay after direct ICE fails or spends eight seconds checking. Ordinary messages and files up to 1 MiB can use the hosted grant. The relay sees addresses, timing and traffic volume. The browsers keep trying to reach each other directly and confirm delivery on the selected direct path before returning the grant. Scheduled-cover rooms require a direct path. An oversized file waits in the sender’s outbox for its recipient; the SDK retries it automatically when both endpoints confirm direct delivery. `observePendingMessageResults(roomId, callback, signal)` reports the explicit per-recipient result to the UI.

Create every new room with `await p2party.createNamedRoom()`. Its `name` and `words` are the invitation. A share link or QR code may carry the name alone. On both devices, `deriveNamedRoom(name, words)` produces a 32-byte capability and a separate 32-byte CPace PIN. Named rooms use the immediate PIN policy with ML-KEM-1024 at bootstrap and a confirmed ML-KEM-1024 + HQC-5 exchange per message and recipient. Browsers can import these functions from `p2party/session` inside a dedicated worker. Set the WASM source on that worker before derivation when self-hosting.

Apps that used `generateRoomInvite`, `generateRandomRoomUrl` or `generateRoomCapability` to create a room must switch to `createNamedRoom()`. Display `name` and `words` to the creator. On a guest device call `deriveNamedRoom(name, words)`, then `joinNamedRoom`. Ask a member for a new invitation to replace a retired link or unversioned invitation phrase.

The four words have 44 bits of randomly generated entropy. The signaling operator sees a room locator against which guesses can be checked offline. Each guess takes one Argon2id computation with 64 MiB and two passes. Existing random-capability invitations encode 256 bits. An optional fifth word checks spelling and adds no entropy. [RFC 9106, Argon2](https://www.rfc-editor.org/rfc/rfc9106) · [RFC 5869, HKDF](https://www.rfc-editor.org/rfc/rfc5869)

### Relay a single send

Capture the people on the selected channel with `p2party.channelRecipients(roomId, channel)`. After reconnecting with `{ relayOnly: true }`, wait until those keys are present in `p2party.channelRecipients(roomId, channel, true)`. Pass `{ relayRecipients: keys }` as the last argument to `sendMessage`. The sender checks this requirement for initial transmission and recovery. A direct connection used earlier may already have exposed the sender's address. The recipient sees a normal end-to-end encrypted message. [W3C, WebRTC 1.0, §4.2.3](https://www.w3.org/TR/webrtc/#dom-rtcicetransportpolicy-relay)

## Install

The tagged GitHub release provides the checked 0.23.0 archive.
[Archive and SHA-512 checksum](https://github.com/p2party/p2party-js/releases/tag/v0.23.0)

```sh
npm install https://github.com/p2party/p2party-js/releases/download/v0.23.0/p2party-0.23.0.tgz
```

Download the archive and its companion checksum from the GitHub release to
verify a local copy before installation. These commands run in the download
directory.

```sh
shasum -a 512 -c p2party-0.23.0.tgz.sha512
npm install ./p2party-0.23.0.tgz
```

The archive includes its WebAssembly cryptography and database worker.
The maintainer publishes to the npm registry separately. When that version
is available, compare its registry integrity with the SHA-512 digest of the
verified archive. A matching digest identifies the same bytes.

```sh
npm view p2party@0.23.0 dist.integrity
openssl dgst -sha512 -binary p2party-0.23.0.tgz | openssl base64 -A
```

The registry value prefixes the Base64 digest with `sha512-`.

To build the artifact yourself instead, see
[Building from source](CONTRIBUTING.md#building-from-source). That path needs an
exact toolchain (Node 26, Emscripten 7.0.1, pinned submodules), because the
release build reproduces the pinned WASM and refuses to emit an artifact it
cannot attest.

## Send a message between two browsers

A complete working page is in
[`examples/browser-mesh/`](examples/browser-mesh/) — serve it, open it twice,
give the second tab the name and four PIN words displayed in the first:

```sh
bunx vite examples/browser-mesh
```

The part that matters is short:

```ts
import p2party from "p2party";

// Creator shares invitation.name and invitation.words privately.
const invitation = await p2party.createNamedRoom("Friday Poker");
// A guest obtains credentials via await p2party.deriveNamedRoom(name, words).
const room = await p2party.joinNamedRoom(invitation);

// Fires once per fully-arrived message, already decoded.
p2party.onMessage(room.id, ({ message }) => {
  console.log("received", message);
});

// A room id does not mean anyone can receive yet.
await p2party.waitForPeers(room.id);
await p2party.sendMessage("hello", "chat", room.id).done;
```

`joinRoom` resolves once the signaling service has assigned the room its id. It
rejects on a timeout rather than waiting forever, and takes an `AbortSignal` if
the user navigates away:

```ts
const controller = new AbortController();
// controller.abort() on unmount, route change, or a Cancel button.

const room = await p2party.joinNamedRoom(invitation, undefined, undefined, {
  timeoutMs: 10_000,
  signal: controller.signal,
});
```

Reading an inbound message needs its Merkle root, which arrives on the room's
`messages` state:

```ts
const rooms = p2party.roomSelector(p2party.store.getState());
const latest = rooms.find((r) => r.id === room.id)?.messages.at(-1);
if (latest) {
  const opened = await p2party.readMessage(latest.merkleRootHex);
  console.log(opened.message);
}
```

## Choose your integration

**`p2party`** — the browser room mesh. It owns signaling, full-mesh WebRTC,
Redux state, IndexedDB/OPFS, the handshake, the ratchet, and transfer with
resume. You own the room capability and policy, the UI, and the optional PIN.

**`p2party/session`** — the cryptography alone, for Node, Bun, native shells or
a custom network. It owns the handshake, the ratchet, uniform encrypted
envelopes and snapshots. **You own the transport**, including message-delimited
framing, peer-key trust and storage — see
[docs/session-api.md](docs/session-api.md).

**`p2party/session` + `p2party/libcrypto.wasm`** — the same, with the exact
release-built cryptographic module loaded from bytes you supply, for offline or
integrity-pinned deployments.

Deeper guides:

- [Getting started](docs/getting-started.md) — the browser tutorial
- [Wire format](docs/wire-format.md) — frame layouts and the handshake ladder
- [Store-free session API](docs/session-api.md) — the `p2party/session` contract
- [Protocol-v4 security boundary](docs/protocol-v4-security.md) — what is and
  is not a guarantee
- [References](docs/references.md) — standards, papers and related projects
- [Roadmap](ROADMAP.md) — what is next, and the open problems it depends on

## Browser mesh

Every peer present in the same room connects to every other peer. The signaling
service coordinates discovery and WebRTC setup; it is not the message hub. A
room with `n` participants therefore has up to `n(n - 1) / 2` peer edges.

`joinRoom()` covers the common case. The two steps underneath it are separate
when you need them — `connect()` starts the join and returns immediately,
`waitForRoom()` resolves once the id arrives:

```ts
await p2party.connect(invite);
// ...render a joining state, wire up other listeners...
const room = await p2party.waitForRoom(invite, { timeoutMs: 10_000 });
```

`joinRoom()` resolving does not mean every peer edge has finished its
handshake. The library gates message cryptography on that separately, so render
peer and message state from the exported store rather than treating the room as
ready for everything at once.

An open RTCDataChannel means its DTLS/SCTP transport is ready. It is not the
protocol-v4 acknowledgement: p2party next runs its authenticated HELLO plus
three chained confirmation flights over the main channel. Message receipts are
a third, delivery-level acknowledgement.

### When a peer sleeps

A phone that backgrounds with its radio off for less than WebRTC's ~30 s ICE
consent timeout used to wake into a permanent split. Its peer had already torn
that edge down and built a fresh one, but the woken side still read
`connected`, reused the dead transport, and let its zombie `main` channel block
a replacement — so no handshake ever ran on the peer's new transport. One side
showed the peer reachable and every send failed undelivered; the other showed
no handshake at all and its sends hung forever. Only a manual reconnect cleared
it.

Seven behaviours now hold the edge together, and each is what the library does
rather than a guarantee about your network:

- **A peer edge is bound to the DTLS certificate it authenticated against.**
  When the remote certificate changes, an already-authenticated transport is
  replaced outright. One that never authenticated is re-authenticated in place
  instead, at most once, so a peer that keeps presenting fresh certificates
  still converges on a replacement rather than looping.
- **Descriptions from a retired transport are discarded**, so an answer
  belonging to a dead connection can no longer poison the one that replaced it.
- **Every failure teardown re-dials the room** under its own debounce budget.
  Deliberate teardowns — `disconnectFromPeer`, leaving, address-book removal —
  do not. A superseded handshake attempt dies quietly instead of tearing down
  the transport that superseded it.
- **A send to a peer that never authenticates fails inside a bounded wait**
  with a stated reason, rather than hanging on the ratchet gate forever.
- **A half-open signaling socket is detected**, by a heartbeat watchdog (25 s
  with no server ping) and on wake events, and marked disconnected so a
  reconnect can run.
- **RTCPeerConnection operations settle when the connection closes underneath
  them**, so a closing connection cannot strand the per-peer lock and wedge the
  socket's ingress queue.
- **An interrupted transfer resumes across an edge re-authentication.** The
  transfer's cipher and its cancel detection follow the cryptographic
  generation rather than the connection object, so a channel closed by a
  re-authentication reads as a resume, not as a peer cancelling on you.

Verified with two separate headless-Chromium processes against a Bun relay
mirroring the signaling server, one process SIGSTOPped whole-tree with its UDP
host-candidate buffers flooded — a phone asleep with the radio off. Across
seven scenarios (baseline, socket drop, a 20 s freeze in each identity role
with the socket dropped and with it kept, and a 45 s freeze) both sides
reconverge and exchange byte-exact messages 0.5–6.5 s after wake, and four
in-flight 8 MiB transfer configurations finish byte-exact with the sender
reporting `delivered`.

Prepared sends now survive sender reloads in the same browser storage and
identity. Pending state and retry/cancel APIs are described in
[durable transfer recovery](docs/getting-started.md). A failed `handle.done`
reports the outcome of that attempt; it does not mean its pending data was
removed. The outbox retains prepared sends for up to 24 hours and cannot recover
an upload whose preparation never finished or whose browser storage was erased.
Current measured recovery results and remaining compatibility limits are in
[the browser report](docs/e2e/README.md).

## Wire format

Fixed 65,490-byte cells, a 65-byte receipt frame, and outer frame tags that make
an application cell, a decoy and a post-quantum healing record indistinguishable
by size. Byte layouts, the handshake ladder and the healing exchange are in
[docs/wire-format.md](docs/wire-format.md).

## What a room invite looks like

Every new named room has a two-word name and four generated PIN words. A guest enters both on p2party.com. A `v5.` room link or a `v5.` 24-word invitation encodes a 256-bit capability. Retired invitation formats need a new room invitation. Signaling v7 uses a domain-separated SHA-512 digest of the canonical capability as a stable room locator and sees which identities join it.

To restrict a room to TURN relays, pass `{ relayOnly: true }` as the fourth
argument to `connect`. The SDK applies the relay ICE policy and forwards only
relay candidates. The known-contacts preference is saved with the room in
IndexedDB. On the next room load, existing capability-bearing preference keys
are migrated out of localStorage.

## PIN rooms

A capability alone authenticates whoever _received the link_. If the link leaks
— a forwarded chat, a screenshot, a shared clipboard — the holder joins. A PIN
adds a second factor over a separate channel: peers must also prove they know
the same short secret, using [CPace](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21),
a balanced PAKE, so the PIN itself never crosses the wire and a wrong PIN fails
the handshake instead of leaking a guess oracle.

PIN mode is **in addition to** identity authentication, never instead of it:

```ts
import p2party, { type RoomPolicyV2 } from "p2party";

const policy = {
  ...p2party.DEFAULT_ROOM_POLICY_V2,
  authMode: "pin",
} satisfies RoomPolicyV2;

// Both peers need these exact bytes, carried out of band — spoken aloud,
// not sent through the same channel as the invite.
const pin = new TextEncoder().encode("correct horse battery staple");

try {
  await p2party.connect(invite, undefined, undefined, { policy, pin });
} finally {
  pin.fill(0); // connect() copied it into the in-memory room vault.
}
```

Room policy is immutable once the room is created locally, and every peer must
present the same policy and the same PIN bytes. The ML-KEM suite is fixed
before the handshake runs — there is no in-band negotiation, no downgrade, and
no classical fallback, so a mismatched peer fails closed rather than quietly
agreeing on something weaker.

PIN bytes are deliberately absent from the public policy, from Redux, from
persisted room records and from logs. Wipe your copy when the room is up.

## Scheduled cover traffic

Encryption hides what you say. It does not hide _that_ you said something —
an observer still sees a burst of frames the moment you press send. Scheduled
cover replaces that pattern with a constant one: every edge in the room emits
fixed-size cells on a fixed cadence whether or not there is anything to send,
and real chunks are substituted into slots that were going to be sent anyway.

```ts
const policy = {
  ...p2party.DEFAULT_ROOM_POLICY_V2,
  coverMode: "scheduled",
  coverCadenceMs: 10_000, // one cycle every 10s
  coverLanes: 2, // parallel schedules per edge
  coverFramesPerCell: 1, // 65,490-byte frames per slot
  coverDurationEpochs: 360,
} satisfies RoomPolicyV2;

p2party.validateRoomPolicyV2(policy); // throws before you build a room on it
```

The bounds are exported — `MIN_COVER_CADENCE_MS`, `MAX_COVER_CADENCE_MS`,
`MAX_COVER_LANES`, `MAX_COVER_FRAMES_PER_CELL`, `MIN_COVER_SLOT_MS` — so a
policy UI validates against the library instead of re-declaring limits that
drift.

Cover is a **room-wide** property: it hides timing only for as long as every
edge keeps emitting on schedule, and it costs bandwidth continuously. It has
been measured on loopback, not across a real network path, and fixed cells over
a fixed cadence are not by themselves traffic-analysis resistance — see
[The Last Hop Attack](https://doi.org/10.56553/popets-2025-0067) for how loop
cover over fixed cascades fails, and the
[security boundary](docs/protocol-v4-security.md) for what is actually claimed.
Immediate delivery remains the default.

## Send, cancel, and read

`sendMessage()` returns a `MessageTransferHandle`, not a promise: `transferId`
identifies this logical send, `cancel()` works even during hashing and channel
setup, and `done` settles after every started peer send and cleanup.

`done` **rejects** when no peer took delivery — an empty room, or a cancel.
Both are ordinary outcomes. The rejection is a `MessageDeliveryError` whose
`result.outcomes` carries the same per-peer detail a resolved value would, so
handle it rather than treating it as a crash. The quickstart above shows the
shape; [docs/getting-started.md](docs/getting-started.md#send-cancel-and-read)
covers reading inbound messages and the metadata-only read that avoids
materializing large files.

## Back up and restore your identity

Named rooms use the selected identity to answer the signaling server’s fresh login challenge and authenticate connections to other members. The account secret stays on the device. Ed25519 is the default. ML-DSA-65 and SLH-DSA-SHA2-192s use a native signing provider. Record the algorithm, recovery phrase and optional password. Choosing a different algorithm produces a different contact.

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

The room’s ML-KEM key agreement and the account’s signature serve different purposes. The application can retire an identity algorithm using `setAllowedIdentitySigningSuites` on its SDK entry point. The policy applies when starting a session or signing in. The separate blind-store protocol has its own credentials. [Session authentication and proof sizes](docs/session-api.md#contact-signing-algorithms)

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

On another device, before connecting, adopt the identity a phrase encodes:

```ts
try {
  const { publicKey } = await p2party.restoreIdentityFromMnemonic(
    typedPhrase,
    password, // omit unless one was used at creation
  );
  console.log("restored", publicKey);
} catch (error) {
  if (error instanceof p2party.InvalidRecoveryPhraseError) {
    // A typo. Nothing was disconnected and nothing was replaced, so keep the
    // form open and let the user fix it.
  }
}

// Both calls leave signaling disconnected. Come back online yourself.
await p2party.connect(roomUrl);
```

**What the phrase is.** 12 to 48 words from the shared wordlist, checksummed
with SHA-512 and stretched by argon2id — salted with the optional password —
into the recovery root. Ed25519 uses this seed directly. The PQ suites derive independent native seeds with HKDF-SHA-512 under a suite-specific label. It borrows the BIP-39 English words and nothing else, so
no BIP-39 wallet can restore one of these identities —
[docs/references.md](docs/references.md) has the exact differences. The
derivation runs one way: an identity can be _created_ from a phrase, never
exported to one.

**Existing identities cannot be exported.** Every identity the SDK generated
before this — and any it still generates on first connect — comes from a random
seed, so no phrase describes it. A newly generated one is recorded as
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

**What restoring does to a running mesh.** It rotates the account key, so it
takes the same exclusive path a purge does: signaling is disconnected, every
room's WebRTC transport is brought to a terminal state, and the cross-signed
X25519 identity is dropped so the next connection regenerates and re-signs it.
Rooms, messages, the address book and cached room PINs are all kept — reconnect
and you are in the same rooms under the restored key. An invalid phrase rejects
with `InvalidRecoveryPhraseError` before any of that starts.

While a phrase is being typed, `validateMnemonicWords(words)` is synchronous
and names the first word that is not in the wordlist; `validateMnemonic(phrase)`
adds the SHA-512 checksum and returns a promise.

## Cryptography without WebRTC

`p2party/session` is the same protocol-v4 cryptography with no Redux, no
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
`pin` bytes instead — the same CPace step the browser mesh uses.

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

`joinRoom()` and `createSession()` are the batteries-included paths. Every step
they take is also a public call, so you can drive the protocol yourself.

**Identity, signing, and recovery phrases.** Keys are Ed25519, and a phrase
derives one deterministically:

```ts
const mnemonic = await p2party.generateMnemonic(256); // 24 words
const keyPair = await p2party.keyPairFromMnemonic(mnemonic); // deterministic
const fresh = await p2party.newKeyPair(); // or just random

const bytes = new TextEncoder().encode("anything you want attributable");
const signature = await p2party.sign(bytes, keyPair.secretKey);
const ok = await p2party.verify(bytes, signature, keyPair.publicKey);
```

**This phrase is not BIP-39, and a BIP-39 wallet cannot restore it.** It draws
its words from the BIP-39 English wordlist and nothing else: the checksum is
the leading bits of SHA-512 rather than SHA-256, entropy runs from 128 to 512
bits (12 to 48 words, where BIP-39 stops at 24), and the seed comes from
argon2id over the normalized phrase — with an optional password used as the
salt — rather than PBKDF2-HMAC-SHA512. The three canonical BIP-39 English test
vectors all fail `validateMnemonic()`. Treat it as a p2party-specific format.

These are the primitives. The identity the mesh actually uses is created,
replaced and restored through
[`createRecoverableIdentity()` and `restoreIdentityFromMnemonic()`](#back-up-and-restore-your-identity),
which take care of the storage, the cross-signed X25519 identity and the
transports authenticated by the outgoing key.

**Room policy as data.** A policy is a value you can encode, hash, compare and
validate before anything touches the network — useful for showing two peers
that they really are about to join the same room:

```ts
const policy = { ...p2party.DEFAULT_ROOM_POLICY_V2 } satisfies RoomPolicyV2;

const encoded = p2party.encodeRoomPolicyV2(policy); // canonical bytes
const digest = await p2party.hashRoomPolicyV3(policy); // stable identifier
p2party.validateRoomPolicyV2(policy); // throws with the offending field

// Peers fail closed on a policy mismatch, so compare before you connect and
// you can say *which* setting differs instead of surfacing a failed handshake.
// `encoded` here stands in for the canonical bytes the other peer sent you.
const theirs = p2party.decodeRoomPolicyV2(encoded);
const agreed = p2party.roomPoliciesEqualV2(policy, theirs);
```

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

**Driving the ratchet by hand.** This is a `p2party/session` concern only. The
browser root installs a healing orchestrator on every peer edge as its channel
opens and drives exchanges on a timer, so a `p2party` room needs none of the
code below. `p2party/session` owns no transport and therefore no scheduler,
which is why it hands you the steps instead.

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
  src="https://cdn.p2party.com/@0.23.0/p2party.min.js"
  integrity="sha512-BlFbazG3/eKP0hoaPwVwNQECPDy/OraET0qfEh6F6FaEZkTfLWaUaUCV35LBCiS9m8t/j1UYo0sgrwQ0h70mXw=="
  crossorigin="anonymous"
></script>

<script type="module">
  // The bundle embeds its worker and fetches its own WASM from the same
  // versioned path, under a build-pinned SHA-512 SRI.
  const name = prompt("Two-word room name (leave empty to create)");
  if (name === null) throw Error("Cancelled");
  const invitation = name.trim()
    ? await p2party.deriveNamedRoom(name, prompt("Four-word PIN") ?? "")
    : await p2party.createNamedRoom();
  if ("words" in invitation) alert(invitation.name + " / " + invitation.words);
  const room = await p2party.joinNamedRoom(invitation);

  p2party.onMessage(room.id, ({ message }) => {
    document.body.append(
      Object.assign(document.createElement("p"), {
        textContent: message,
      }),
    );
  });

  await p2party.waitForPeers(room.id);
  await p2party.sendMessage("hello from a script tag", "chat", room.id).done;
</script>
```

Open that file in two tabs, enter the first tab’s room name and four words in the second, and they
connect directly to each other.

The three published objects:

```text
https://cdn.p2party.com/@<version>/p2party.min.js  UMD bundle -> window.p2party
https://cdn.p2party.com/@<version>/db.worker.js    IndexedDB/OPFS worker
https://cdn.p2party.com/@<version>/libcrypto.wasm  the cryptographic module
```

The `integrity` value above is this release's bundle, and the release build
fails if the README and the built artifact ever disagree — so it is safe to
copy verbatim. The worker, if you host it yourself, is
`integrity=sha512-wXyT9t1Ub02bmDquWR0Kw+aFIhO1SDNYy8bWDUsXZG9z3hLTHm0XUWcmKt5CJQHWiowA4NKs51und1q1tvPzBQ==`.

The WASM is integrity-checked whether or not you pin the script: that hash is
compiled into the bundle and cannot be turned off.

## Local, self-hosted, or release-pinned WASM

The browser root fetches the exact versioned CDN WASM by default. Before it
instantiates the bytes, the loader computes their SHA-512 and compares it with
the build-pinned digest, on every runtime. The request also carries that digest
as its SRI `integrity` value, which browsers enforce and Bun ignores. A
self-hosted app can point the loader at the same release bytes before calling
`connect()`:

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
| [Redux Toolkit](https://redux-toolkit.js.org/)                                                | The browser root's state store                                   |
| [BIP-39 wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/bip-0039-wordlists.md) | The 24-word capability and recovery-phrase encoding              |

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
