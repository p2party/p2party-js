# Roadmap

The browser lab verifies a signed two-store introduction in a median 11.565 s on one M2 Max, compared with 23.069 s on the four-second reference profile. Both profiles exchanged about 37.05 MB across the two local peers. The SDK study links the earlier research and its limitations. [Measurements and research history](examples/browser-rendezvous/README.md#what-the-browser-spent-on-discovery)

Direction, not a schedule. Nothing here is promised by a date — the only dates
below say when a measurement or an observation was taken — and anything in
"Research directions" may turn out to be a bad idea once it is studied
properly. What the current source release contains is described in the
[README](README.md) and bounded honestly in the
[protocol-v4 security boundary](docs/protocol-v4-security.md).

Citation numbers refer to [docs/references.md](docs/references.md).

## Where things stand

In 0.24 the named-room mesh, which used signaling protocol 7, is
removed: the signaling server's door release refuses protocol 7. Rooms are `@p2party/rooms`,
on signaling protocol 8, and the main `p2party` entry keeps only the account
identity, its backup and the purges. The record below of the mesh's recovery
and measurements describes that removed stack.

The SDK `0.18.0` includes durable sender recovery, selective scheduled receipts,
sparse-PQ overlap handling, and disabled secret-bearing DevTools integration.
Signaling protocol 5 provides authenticated room membership snapshots and targeted
mesh repair. On November 27 the public browser app used the tagged SDK archive
and two fresh browser pairs verified stored text and a 32 KiB disk-backed
file. Browser statistics identified a direct host/server-reflexive path for
one pair and a forced relay/relay path for the other. Local runs recovered a 16 MiB file and resumed a 64 MiB
file across a sender reload. [Public web client](https://p2party.com) ·
[SDK release evidence](docs/e2e/README.md) ·
[Signaling health](https://signaling.p2party.com/health)

P2Party Testnet 1 is a separate, live server and native-library experiment.
A fresh wallet installation read the public genesis head at height zero. The
genesis defines 128 valueless units and one validator orders native transfers.
An ethers client and a viem client moved the same funded unit at heights 2
and 3 using the two supported post-quantum signature suites. Rooms, peer
authentication and file transfer use no ledger, staking or payment step.
A local second node has replayed both signing suites into a separate database,
matched receipt-history digests, and rejected a conflicting history. A separately
operated host, signed consensus checkpoints, fork choice and finality are open.
EVM execution and mainnet monetary rules remain separate design work. [Testnet guide](https://github.com/p2party/p2party-js/blob/master/docs/testnet-1.md) ·
[Native transfer library](https://github.com/p2party/libdemos)

- protocol v4 — hybrid interactive 3DH plus ML-KEM bootstrap. The two secrets
  are combined by `HKDF-Extract` over a fixed-order concatenation —
  `3DH ‖ ML-KEM`, or `CPace-ISK ‖ 3DH ‖ ML-KEM` in a PIN room — expanded under
  a domain separator that names the mode and the ML-KEM parameter set. It is
  not an XOR, and it is deliberately not X-Wing: see the comment and
  `hybridKdfDomain` in `packages/session/src/handshakeCore.ts`. Three chained
  confirmation flights and a per-edge Double Ratchet follow;
- identity anchoring — a session authenticates its peer against the identity
  key the caller supplies (`peerIdentityEd25519PublicKey` in
  `@p2party/session`). The SDK has no automatic trust-on-first-use store;
- sparse post-quantum healing — the OFFER/ADVANCE/ACK epoch exchange, with
  persist-before-dispatch and application traffic blocked mid-exchange;
- rooms kept by their members (`@p2party/rooms`): every text and file sealed for
  one recipient, every file chunk checked against its author's signed root,
  and a words-and-PIN door on a signaling server that speaks protocol 8 (see
  [design and wire](docs/one-room.md));
- a store-free `@p2party/session` API for non-browser transports.

## Near term

### Known open, in priority order

1. **Device and network coverage.** A physical iPhone on a separate 5G
   hotspot recovered one shared room through another and resumed interrupted
   uploads and downloads. The Linux network lab exercised an IPv6 prefix
   change. Next, run two handsets on different carriers through repeated
   handoffs and long suspensions. Record the time to visible feedback and to
   the first confirmed message, and verify file contents in both directions.
   [Field results](https://p2party.com/blog/the-packages-are-on-npm/#recovering-a-room-through-another-shared-room)

2. **Handshake verification.** Run the baseline and threat profiles of the
   no-PIN bootstrap model, check that honest peers can complete the handshake
   and review the resulting traces. [Model and assumptions](formal/proverif/)

The named-room recovery harness (`docs/e2e/desync/`), its measurements, and
the named rooms' scheduled cover and durable outbox were removed with the
named rooms in 0.24; they and their results are in the history
before commit `c31d5a4`.

**Independent security audit.** The protocol has had no third-party review.
This is the single most valuable thing that could happen to the project, and
no amount of internal testing substitutes for it.

**Untangle the module graph.** The import cycles lived in the named-room
stack: `store.ts`, the RTK Query layer (`api/signalingServerApi.ts`,
`api/webrtc/*`) and the handlers. That stack was removed in 0.24.0. The
sources are now in layers (crypto and protocol, then session, then net and
rendezvous, then rooms), and the lint refuses an import that points up.
[Source layers](docs/layers.md)

**Use the shared protocol in the server.** The seven SDK packages now have
independent npm and GitHub releases. The next consumer is p2party-server.
Adopting `@p2party/protocol` there would give the server and the SDK one
implementation of the signed operator descriptor rules.

**Identity backup and restore.** The SDK flow now exists:
`createRecoverableIdentity()`, `restoreIdentityFromMnemonic()` and
`getIdentityBackupStatus()` create, adopt and describe an identity derived from
a recovery phrase, with tests over the ordering the swap depends on. See
[Back up and restore your identity](docs/getting-started.md#back-up-and-restore-your-identity).
The derivation is one way, which is the residue: an identity generated randomly —
every identity that existed before these calls — cannot be exported, only
replaced, and replacing it is an identity-key change every contact sees. There
is no migration for those users beyond that trade. The p2party.com application
provides the create/restore flow and explains that replacing a random identity
changes the key seen by contacts.

## Research directions

Each of these is a real open problem, paired with the prior work that would
have to be answered.

None of them is a known vulnerability. They are properties p2party does not
claim, and research it would have to do before claiming them. The metadata the
shipped design does expose to the signaling operator is stated plainly in the
[security boundary](docs/protocol-v4-security.md) rather than listed here as
though it were a defect.

**Server-blind rendezvous.** A room's private introduction runs through two
blind stores, and a door's signaling operator sees the door's SHA-512
locator, its holders' sockets and the timing of knocks
([what each party learns](docs/one-room.md#9-what-each-party-learns)).
Hiding presence and timing from the operators too means answering DP5's
private-presence design, _Private Signaling_ (USENIX Security 2022), and Tor's
onion rendezvous protocol, plus deciding whether Oblivious HTTP (RFC 9458) and
Privacy Pass (RFC 9576) can carry the introduction without reintroducing a
trusted observer.

This one has a written architecture ahead of the others:
[the L2 blind-rendezvous spec](spec/spec-architecture-l2-blind-rendezvous.md)
covers the presence board, pairwise inboxes, tiers, and release gates. An
annotated bibliography of the verified prior art behind it is maintained
alongside the spec but is not published in this repository.

It also has code. `packages/rendezvous/` holds the operation codec, admission
policy, presence projection, carrier envelope and derivations, with their
tests. It is its own package, `@p2party/rendezvous`, and no other package uses
it. So: implemented components, unwired, held behind the spec's own release
gates rather than behind missing code.

Since September 2026 those components have also been shown to fit together. A
flagged prototype in the same package runs
two headless browsers that share nothing but a 32-byte room capability against
two store processes with no signaling server anywhere in the test: presence and
the four pair flights are carried blind, a WebRTC edge opens from the exchanged
SDP with DTLS verified on both sides, the existing protocol-v4 session runs over
it, and messages round-trip byte-exact — including with one store killed, one
store lying, and one browser able to reach only one of the two. It changes
nothing above: the prototype is not exported either, its stores refuse to start
without two environment flags, its route family is `prototype-v1`, its admission and allocation are open, and two store processes
on one laptop are one fault domain. It demonstrates a shape rather than
establishing a property, and
[`docs/blind-rendezvous-two-store-prototype.md`](docs/blind-rendezvous-two-store-prototype.md)
opens by saying at length what it does not claim.

The local stores and clients now support an opt-in append schedule. A
matched loopback study recovered two delivery windows when chunk reads
were delayed by 800 ms. Measuring browser and device latency distributions
is the next step before choosing a default. [Profile study and data](docs/rendezvous-latency-2026-09/slot-order-study.md)

**Finding peers across independently operated servers.** A room today lives on
exactly one signaling service. Federating discovery is what makes self-hosting
useful to anyone but the host, and it is also the precondition for the
strongest privacy tier: read privacy against a single malicious server is
achievable, write privacy against one is not, so trust-splitting needs a second
operator who is not us. The prior art here is mostly cautionary — Matrix
replicates full room state to every participating homeserver, Nostr relays
receive each client's interest graph in plaintext, and libp2p's rendezvous
protocol registers under plaintext namespaces — so the open question is how to
cross a server boundary without turning each additional server into another
observer. Binding rooms to boards rather than users to home servers appears to
avoid a server-to-server protocol entirely — unless robust private writes are
audited in the manner of Express, which needs a replica-to-replica channel
inside a board group. Whether that avoidance survives contact with abuse
control and availability is unproven.

**Censorship resistance for the rendezvous path.** Distinct from blindness: an
adversary who cannot read the board can still stop clients from reaching it,
and a design that requires contacting several servers fails closed when they
are blocked. The work is multi-route board access, resistance to active
probing, and enough board diversity that no single jurisdiction or CDN is the
blocking target. Snowflake (USENIX Security 2024) is the deployed precedent
worth studying closely, since it already does broker-mediated WebRTC
circumvention at scale.

**Byte-uniform KEM encodings, if a wire layer ever exposes them.** ML-KEM
public keys and ciphertexts are not uniform random bytes, and a distinguisher
that can read the raw encoding separates KEM material from padding.
[Kemeleon](https://eprint.iacr.org/2024/1086), introduced in Günther, Stebila
and Veitch's _Obfuscated Key Exchange_, is the mapping that fixes it.

This entry previously overstated it. Kemeleon is prior art we have to cite,
not a bug we currently have. Every KEM record p2party sends today travels inside
an authenticated fixed-size application cell and then inside DTLS, so an
observer at or before DTLS/TURN — the adversary this project actually claims —
sees AEAD ciphertext, not ML-KEM coefficients. Applying a raw-byte uniformity
test at that position is a layer error; see the adjudication in
[docs/paper-prior-art-and-related-work.md](docs/paper-prior-art-and-related-work.md).

It starts to matter the moment a wire layer carries KEM material outside the
encrypted envelope, which server-blind rendezvous needs almost by definition:
an introduction has to be readable before a session exists to encrypt it.
Packet traces confirming that no KEM bytes appear outside the envelope are the
check that keeps this entry closed.

**Cover traffic that survives analysis.** Fixed cells and a fixed cadence are
the easy half. _The Last Hop Attack_ (PoPETs 2025) shows how loop cover over
fixed cascades fails, and Maybenot and Tamaraw give a framework for evaluating
a defence rather than asserting one. p2party should be measured against these
before scheduled cover is described as traffic-analysis resistance rather than
as timing cover.

**Group state beyond a pairwise mesh.** An n-party room is currently n(n−1)/2
independent pairwise sessions, which is simple and hard to break but scales
quadratically and gives no group-level forward secrecy. MLS (RFC 9420, and
`ts-mls` for a browser implementation) is the obvious comparison; the
post-quantum framing is Connell et al., _A Quantum-Safe Private Group System
for Signal from Key Re-Randomizable Signatures_
([ePrint 2026/453](https://eprint.iacr.org/2026/453), preprint, presented at
Real World Crypto 2026), which rebuilds the Signal Private Group System on
ML-DSA-based re-randomizable signatures.

**Formal analysis.** The handshake is interactive, adds CPace and transport
binding, and uses its own domain-separated combiner — so none of the existing
PQXDH or Double Ratchet proofs transfer to it directly. A ProVerif or
CryptoVerif model in the style of Bhargavan et al.'s PQXDH verification would
turn the current implementation claims into analysed ones.

A first step exists and is explicitly not a proof. `formal/proverif/` holds an
838-line symbolic model of the no-PIN pairwise bootstrap after triple
confirmation, with `PROFILE_BASELINE` and `PROFILE_THREAT` query profiles in
the C-preprocessor style of the PQXDH artifact. Both profiles preprocess
cleanly with `cpp -P -traditional-cpp`. **Neither has ever been run**: ProVerif
is not installed, so no parser or solver result has been recorded, and nothing
in it may be cited as a verified property. `formal/proverif/README.md` states
its own limits — the Ed25519 anchor is assumed pre-authenticated, and the
symbolic `hybrid_extract` cannot say anything about whether the real combiner
is robust. Installing ProVerif and getting both profiles through it, traces
reviewed, is the next milestone.

**Private swarm transfer.** A fail-closed BitTorrent extension carrying
p2party sessions over fixed cells — BEP 3/10/27 for the base protocol and
private-torrent semantics, with I2P's ECIES-X25519-AEAD-Ratchet and OneSwarm
as the prior art for what does and does not work.

## Non-goals

- **A hosted service that can read messages.** The signaling server coordinates
  discovery. It is never the message hub, and no feature is worth changing
  that.
- **Backward compatibility across wire breaks.** v4 does not resume v3 peers or
  v3 crypto rows, deliberately. A cryptographic fallback path is a downgrade
  attack surface.
- **Claiming properties that have not been demonstrated.** If a guarantee is
  not tested, it does not go in the README.

## Contributing

The near-term list is where help is most useful, particularly the verification
harnesses and the module-graph cleanup. See
[CONTRIBUTING.md](CONTRIBUTING.md); report security issues privately via
[SECURITY.md](SECURITY.md).
