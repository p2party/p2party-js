# Protocol-v4 security boundary

This document describes peer wire protocol 4: the handshake and message protection of `p2party/session`, which the rooms of `p2party/room` run on every link between two members. It records the implemented checks and their limits. What a room adds on top (per-recipient envelopes, signed file roots, the door) and what each party of a room learns are in [One room](one-room.md). Independent review of the combined message exchange remains open.

The named rooms of earlier releases, their WebRTC mesh on signaling protocol 5 to 7, their durable outbox and their scheduled cover were removed in 0.24.0-room.7.

Protocol v4 is a clean wire break. Missing, malformed, older, and mismatched
wire versions fail closed; there is no legacy cryptographic fallback.

## What establishes a peer edge

There are three different acknowledgements in the system:

1. An `RTCDataChannel` becoming `open` means the DTLS/SCTP transport and that
   channel are ready. An in-band channel may have completed its DCEP OPEN/ACK,
   but this is not p2party identity or key confirmation.
2. The protocol-v4 handshake runs over the open main channel. After HELLO,
   responder CONFIRM, initiator CONFIRM, and responder FINISH, the peers have
   authenticated the same hybrid root and initial ratchet keys.
3. A room's delivery acknowledgements travel inside the authenticated session.
   They are delivery signals, not handshake establishment.

An open data channel therefore is necessary transport readiness, not an
established p2party crypto session.

The handshake combines:

- interactive 3DH proving possession of fresh ephemeral X25519 keys and
  dedicated long-term X25519 identity keys;
- Ed25519-pinned identities cross-signing those X25519 identity keys with a
  domain-separated transcript;
- one ML-KEM shared secret, with the parameter set (512, 768 or 1024) fixed by the policy before traffic;
- draft-21 CPace in PIN rooms; and
- HKDF/HMAC transcript binding and three chained key-confirmation flights.

The authenticated channel input binds the channel identifier, initiator and
responder Ed25519 identities, ordered endpoint fingerprints, and exact ML-KEM
suite tag. The room policy is fixed before traffic; a suite/mode mismatch
poisons the transcript instead of negotiating or falling back.

The initiator returns established only after receiving and verifying FINISH.
The responder returns after successfully sending FINISH. Losing that final
flight can leave the responder complete while the initiator waits and
eventually fails. That is an availability/common-knowledge limit of the final
message, not evidence that an attacker learned the root key.

## Post-handshake message protection

Every authenticated peer edge owns independent Double Ratchet state. Either
role may send first, and simultaneous first sends are tested. Each logical
message consumes one message-key step; its chunks share the authenticated
ratchet header and use fresh nonces. Failed authentication rolls back the
candidate receive state, and skipped-key storage is bounded.

A room keeps each link's ratchet roots, chain keys, skipped message keys and
sparse-PQ state in memory. A reload or replacement link performs a fresh
authenticated handshake. The browser database keeps only the account identity;
its upgrade removes everything earlier releases stored. Applications using the
store-free `p2party/session` API can export and restore a generic pair session until they adopt a confirmed message channel. A replacement confirmed channel requires fresh authentication.

Each chunk frame is exactly 65,490 bytes:

```text
type(1) || DH public key(32) || N(8) || PN(8) || PQ epoch(8) ||
nonce(12) || encrypted fixed plaintext cell(65,405) || AEAD tag(16)
```

The AEAD additional data is 121 bytes: the transfer's 64-byte Merkle root
followed by the first 57 bytes of the clear header (type, DH public key, N, PN
and PQ epoch). The fresh random 12-byte nonce, which completes the 69-byte
clear header, is not part of the additional data; it is the AEAD nonce, so a
changed nonce fails the tag check. The PQ epoch is an unsigned 64-bit counter
— widened from v3's single byte so the sparse post-quantum healing epoch
cannot wrap.

The fixed frame geometry absorbs the ratchet and AEAD overhead into the cell
budget. Random padding and decoy slots can hide the exact payload length within
one transfer's chosen number of frames. Handshake flights are suite- and
step-dependent.

## Guarantees, assuming authenticated peer keys

With a correctly pinned peer Ed25519 identity, uncompromised endpoints, matching
room configuration, and successful confirmation, the implementation is
designed to provide:

- mutual possession authentication for the cross-signed X25519 identities;
- optional shared-PIN authentication in addition to identity authentication;
- a hybrid initial root dependent on both classical 3DH and the selected
  ML-KEM exchange;
- transcript binding to roles, identities, endpoint fingerprints, policy
  suite, KEM fields, and initial ratchet public keys;
- confidentiality and integrity for message cells;
- forward evolution, and post-compromise recovery from later uncompromised
  X25519 DH ratchet turns against an adversary that cannot break X25519.
  Against one that can, recovery comes only from the next completed sparse
  ML-KEM healing exchange, so between exchanges it is classical only. An
  exchange becomes due, on the side whose turn it is to offer, after 64
  application messages or 24 hours; in the store-free session API it runs
  only when the integrator calls `prepareHealing()`;
- tamper rejection for every message cell;
- replay rejection: the session API's `decrypt()` opens each message at most once: a repeat
  raises `SessionReplayError` while the message's chain is the current
  receiving chain or one of the 256 most recently superseded ones, and fails
  authentication after that; and
- bounded out-of-order key retention.

These are implementation claims, not a claim of equivalence to Signal's PQXDH
proofs or to a standardized X-Wing combiner. p2party's handshake is interactive,
includes transport and optional CPace binding, and uses its own explicitly
domain-separated combiner. The code has not completed an independent
third-party cryptographic audit or a ProVerif/CryptoVerif analysis.

## Observable metadata

Encryption does not hide all communication metadata. A network observer can
still estimate connection timing, endpoints where WebRTC exposes them, packet
volume, transfer duration and traffic bursts. An endpoint peer necessarily
learns the plaintexts it decrypts, the peer's identity, message ordering and
transfer activity.

Fixed chunk cells hide exact plaintext length only within the frame-count
bucket and chosen decoy allocation. Observers still see when a message starts
and when it ends: fixed cells without a schedule are not cover traffic.

What the signaling operator of a door, a lookup or introduction store, and a
relay learn about a room is set out party by party in
[One room, section 9](one-room.md#9-what-each-party-learns).

## Signaling and TURN correctness boundary

A door's signaling server speaks protocol 8. Its frames, what it stores and
for how long, and its online-guess limits are in
[One room, sections 2 and 3](one-room.md#2-door-registration-signaling-protocol-8).

The relay sees source addresses, allocations, timing and byte counts. A
relay grant carries a Unix expiry, which the client checks lies within the
allowed lifetime. The operator that issues a grant can associate it with the
request that asked for it.

The first client frame carries its public Ed25519 identity key and a signature
over the UTF-8 string `p2party-signaling-auth-v2`, a zero byte, the lowercase
WebSocket host (including any nondefault port), a zero byte and the server's
32-byte nonce. The server checks this against its configured host. The
WebSocket upgrade URL omits the public key. The signaling operator still
sees the identities that connect and controls availability.

## Shipped, implemented core, and research

| Status                    | Boundary in 0.24.0-room.7                                                                                                                                                                                                                         |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Shipped                   | Protocol-v4 hybrid 3DH + policy-fixed ML-KEM-512/768/1024 bootstrap; optional CPace PIN; chained triple confirmation; per-edge Double Ratchet; fixed message cells; sparse post-quantum healing; store-free `createSession()`/`restoreSession()`. |
| Shipped, on top           | Rooms kept by their members (`p2party/room`): per-recipient envelopes, signed file roots, the words-and-PIN door and the link's door. See [One room](one-room.md).                                                                                |
| Research/design direction | Server-blind rendezvous beyond the two-store introduction; group state beyond pairwise links; machine-checked formal analysis comparable in scope to PQXDH work.                                                                                  |

## Deployment obligations

Applications using `p2party/session` own several security-critical jobs:

- authenticate or explicitly TOFU-pin peer Ed25519 keys;
- bind the session to a real transport context and route handshake frames
  without cross-session confusion;
- keep long-term Ed25519/X25519 secrets in protected storage;
- encrypt snapshots at rest and enforce rollback protection;
- wipe caller-owned PIN, identity-secret, WASM scratch, and snapshot buffers
  when their lifecycle ends;
- enforce timeouts, message-size/resource limits, and abuse controls; and
- update JavaScript and its exact release-matched WASM together.

For the entry points and artifact behavior, see
[Getting started](getting-started.md). For the standalone transport and
snapshot contract, see [Store-free session API](session-api.md).
