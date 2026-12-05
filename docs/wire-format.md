# Wire format

Chunk geometry is defined in
[`src/utils/constants.ts`](../src/utils/constants.ts) and byte-matched in
`utils.h`. Scheduled control subtypes are defined in
[`coverCell.ts`](../src/cryptography/coverCell.ts); immediate transfer controls
are defined in [`immediateDisposition.ts`](../src/handlers/immediateDisposition.ts).
For what these frames do and do not protect, read the
[protocol-v4 security boundary](protocol-v4-security.md).

## Outer frame types

One tag byte leads every frame on a data channel.

| Tag | Name                    | Size on the wire                           | Carries                                             |
| --- | ----------------------- | ------------------------------------------ | --------------------------------------------------- |
| 1   | `HANDSHAKE`             | step-dependent                             | HELLO, CONFIRM, FINISH                              |
| 2   | `CHUNK`                 | 65,490 B                                   | one fixed application cell                          |
| 3   | `RECEIPT`               | 65 B                                       | SHA-512 acknowledgement token                       |
| 4   | `COVER`                 | 65,490 B                                   | scheduled dummy or encrypted control                |
| 5   | `PQ_CONTROL`            | 65,490 B                                   | sparse-PQ OFFER / ADVANCE / ACK                     |
| 6   | `IMMEDIATE_DISPOSITION` | 66 B                                       | immediate resume capability or CANCEL               |
| 8   | `PREKEY_CHUNK`          | 65,490 B                                   | a named message's first cell and its prekey capsule |
| 9   | `PREKEY_CONTROL`        | 5 B + packet immediate, 65,490 B scheduled | prekey advert, abandon or recovery start            |

Tags 2, 4, 5 and 8 have equal payload lengths. The frame tags travel inside
WebRTC's DTLS transport; packetization, timing and total traffic remain
observable. Scheduled real data uses tags 2 and 8 in a scheduled lane slot.
Tag 7 is retired.

### Named per-message prekeys

A named room's signed policy selects ML-KEM-1024 + HQC-5 v5.1.0 per message (`mlkem1024-hqc5-v510-v1`). Since SDK 0.22.0 each member keeps, per authenticated edge and direction, a pool of single-use key pairs and advertises their public keys to the peer: two on a path through a TURN relay, seven on a direct path, refilled when the unconsumed pool falls to half. An advert is `kind(1) ‖ AES-256-GCM(id(8) ‖ ML-KEM pk(1,568) ‖ HQC pk(7,237), …)` under a control key derived from the handshake exporter, with 64-identifier replay protection. The sender encapsulates to one unused advertised pair for each message and recipient. Both ciphertexts, sealed with AES-256-GCM to the message's Merkle root and prekey identifier, form a 16,017-byte capsule. Since SDK 0.23.0 the sender encapsulates to each advertised pair when its advert arrives, so a send only derives the message key and seals.

The first cell therefore has 16,017 fewer bytes of capacity than the others. Since SDK 0.23.0 it carries its own share of real bytes: at 90% fill, 41,306 in the first cell and 55,721 in every cell between the first and the last, each starting at a random offset in its cell's unfilled share. A receiver learns both sizes from the transfer's chunks and places chunk i > 0 at first size + (i − 1) × uniform size. A 1 MiB file takes 20 cells. A 0.22 receiver expects one size for every cell but the last and refuses the second full cell.

The first cell of a named message has tag 8. Its staged plaintext ends in 16,017 bytes of zero padding; only the prefix is encrypted, and the capsule follows the AEAD tag in the padding's place. The receiver restores the zero tail before hashing, so every recipient verifies the same Merkle leaf. Later cells are ordinary tag-2 cells under the same message key. The receiver opens the capsule into a candidate key and consumes and erases the prekey only after a cell under it passes both its AEAD and its Merkle proof. A sender submits index 0 before the shuffled later cells; a later cell that arrives first is dropped and recovered by the bounded missing-cell retransmission. Every retry on the same authenticated session reproduces the original cell byte for byte. A cancelled message, or any message whose capsule never left, sends an abandon (`kind(1) ‖ AES-256-GCM(id)`, 37 bytes) so the receiver releases the pair. A receiver opens one capsule per identifier, the first that succeeds, and releases a candidate that no cell consumes within two minutes. A sender whose pool stays empty for two seconds sends a stock report (`kind(1) ‖ AES-256-GCM(highest identifier seen(8) ‖ 64-identifier seen window(8) ‖ count(1))`, 46 bytes), backing off to 30 seconds; the receiver re-sends the advertised pairs the peer never saw and otherwise refills. Every key on the edge also depends on the handshake exporter of that edge generation.

After fresh authentication with the same recipient, a sender keeps the logical transfer and its verified receipts and seals only the missing chunks under a new prekey. If index 0 was already acknowledged, a recovery start (`kind(1) ‖ id(8) ‖ Merkle root(64) ‖ capsule`, 16,090 bytes) precedes them: on `main` in an immediate room, as the first cell of the message's own lane in a scheduled room. Named-room handshake flights carry step tags 0x11–0x13 and bind `p2party/named-prekeys/v1` into the transcript, so a peer still running the confirmed per-message exchange fails the first flight as a policy mismatch.

## Chunk frame — 65,490 bytes

```text
 0        1                     33      41      49        57         69                        65,474    65,490
 +--------+---------------------+-------+-------+---------+----------+-------------------------+---------+
 | type=2 | ratchet dhPub (32)  | N (8) | PN(8) | pqEpoch | nonce    | ciphertext (65,405)     | tag(16) |
 |  (1)   |                     |  BE   |  BE   |  (8) BE |   (12)   |                         |         |
 +--------+---------------------+-------+-------+---------+----------+-------------------------+---------+
 |<---------- in AAD after the Merkle root: 57 bytes -->|          |
 |<------------------- clear header: 69 bytes ---------------------->|
```

- The AEAD additional data is 121 bytes: the transfer's 64-byte Merkle root
  followed by header bytes 0–56 (type, DH public key, N, PN, pqEpoch). The
  12-byte nonce is not in the additional data; it is the AEAD nonce, so a
  changed nonce fails the tag check.
- `pqEpoch` is an unsigned 64-bit counter. v3 used a single byte; v4 widened it
  so the sparse-PQ healing epoch cannot wrap.
- The plaintext cell is always 65,405 bytes, so at most **61,912 bytes** are
  caller payload; the remainder is metadata, the Merkle proof, and padding.
- ChaCha20-Poly1305 supplies the 16-byte tag.

## Receipt frame — 65 bytes

```text
 0        1                                                          65
 +--------+-----------------------------------------------------------+
 | type=3 | SHA-512 receipt token (64)                                 |
 +--------+-----------------------------------------------------------+
```

Both per-chunk acknowledgements and the terminal content-hash acknowledgement
use this exact geometry, so a completion is not distinguishable by size.
Chunk tokens bind the transfer Merkle root, original chunk index and leaf hash.
The sender resolves them through its staged chunk index and persists the
per-recipient acknowledgement before updating the live have-set. A terminal
immediate receipt must equal the message's content hash. These frames use the
authenticated concrete message channel and its current identity gate.

## Scheduled control cells — 65,490 bytes

```text
type=4(1) || edge binding(32) || counter(8) || reserved zero(8) ||
PQ epoch(8) || nonce(12) || ciphertext(65,405) || AEAD tag(16)
```

All 69 header bytes are authenticated. The key binds the room's suite, edge,
direction and PQ epoch. After authentication and counter replay rejection,
the plaintext is `subtype(1) || payload length(4, BE) || payload || zero pad`:

| Subtype | Meaning          | Payload                                                                |
| ------- | ---------------- | ---------------------------------------------------------------------- |
| 1       | Dummy            | Empty                                                                  |
| 2       | CANCEL           | Transfer Merkle root (64 B)                                            |
| 3       | Terminal receipt | Transfer Merkle root (64 B), followed by the same root as token (64 B) |
| 4       | Chunk receipts   | Transfer Merkle root (64 B), followed by 1–64 chunk tokens (64 B each) |
| 5       | Receipt request  | Transfer Merkle root (64 B)                                            |

Subtype 4's authenticated payload length determines the token count; partial
tokens, empty batches and batches over 64 tokens are rejected. Only tokens for
one transfer root share a batch. A subtype 3 token unequal to its root cannot
complete a send. Each chunk token must resolve to the tracked transfer, root
and a valid original index. The durable owner also binds room, recipient ID
and public key; a stale owner cannot advance live state after a storage await.
A recipient's CANCEL records refusal only for that recipient.

Receipts and CANCELs replace dummy slots in the existing schedule. The pending
outbound control queue is bounded to 4,096 token/control units; dropping a
queued acknowledgement may require a later retransmission. A terminal receipt
supersedes unsent chunk acknowledgements for the same root, preserving the
first available reverse slot for completion even at long cadences. Other roots
and queued CANCEL controls retain their order. Live have-set
membership uses an O(1) `Set` lookup without copying the set per slot. A resumed
producer scans original indices once and emits missing chunks. A resumed sender requests the terminal receipt in a scheduled control slot. The receiver replies only for a verified file received from that signing identity in that room. Index scanning
and durable token lookups do not imply globally sublinear processing, and fewer
real chunks do not reduce the fixed scheduled cell count.

Subtype 4 is a protocol-v4 wire addition. Earlier clients reject and drop this
unknown subtype and keep using subtype 3 completion. They cannot selectively
resume scheduled chunks; a missing terminal receipt can require whole-transfer
replay. Subtype 3 is never reused for chunk tokens, because earlier clients
treated any subtype 3 receipt for a tracked root as completion. These additions
do not introduce a fallback to an earlier cryptographic protocol version.

## Immediate pause and cancellation — 66 bytes

```text
type=6(1) || kind(1) || transfer Merkle root(64)
```

Kind 0 announces resume support; kind 1 is explicit CANCEL. An immediate
message channel opened with DCEP protocol `p2party-resume-v1` promises that a
bare close may pause the transfer. A supporting receiver echoes kind 0 after
the identity gate opens. The current client treats any bare close as an
interruption, including a close before this echo. CANCEL is accepted once per concrete channel, only under its current
authenticated gate and exact root. Malformed, unknown, stale and cross-root
controls have no effect. This control relies on the authenticated DTLS/SCTP
channel; it has no separate application AEAD envelope.

An explicit cancellation sends kind 1 before closing. A transient failed
attempt closes without CANCEL, allowing a supporting receiver to retain its
partial data for bounded resume. Earlier clients ignore type 6 and retain
their close-as-cancel behavior. At a fresh immediate attempt the new sender
starts a fresh live chunk have-set and rebuilds it from the receiver's paced
receipt replay, so deleted legacy partials cause full resend
instead of trusting stale acknowledgements. The store-free session API does
not implement this WebRTC channel contract.

## Handshake ladder

```text
initiator                                                     responder
    |                                                              |
    |-- HELLO    = tag ‖ sid(32) ‖ EK(32) ‖ Y(32) ‖ idX25519(32)   |
    |             ‖ crossSig(64) ‖ mlkemPub(pk) ‖ mlkemCt(0…)  --> |
    |                                                              |
    | <-- HELLO  = same layout; pub all-zero, ct encapsulates ----- |
    |                                                              |
    | <-- CONFIRM = tag ‖ dhPub(32) ‖ mac(64) --------------------- |
    |-- CONFIRM  = tag ‖ dhPub(32) ‖ mac(64) --------------------> |
    | <-- FINISH  = tag ‖ mac(64) --------------------------------- |
    |                                                              |
  established                                                 established
```

The unused fixed-width KEM field must be canonical all-zero — a non-zero
spelling poisons the transcript rather than being ignored. The initiator is
established only after verifying FINISH; the responder after sending it.

## Sparse post-quantum healing

```text
    A                                                    B
    |-- OFFER   (new ML-KEM public key, epoch e+1) ---->  |
    | <-- ADVANCE (echoes the complete OFFER, + ct) ----- |
    |-- ACK     (confirms the epoch is live) ---------->  |
```

An ADVANCE embeds the entire OFFER it answers, so a fork is byte-detectable
rather than something both sides have to reconcile. Each side persists its
mutated state **before** dispatching, and application traffic is blocked while
an epoch is in flight.

The browser scheduler starts a local exchange only when no real producer,
derive-to-enqueue reservation, message channel or queued receive work remains.
Dummy/control cover alone does not hold it back. A remote exchange blocks new
application admission and drains reservations before the durable transition;
it does not wait for a long scheduled send to finish. A committed new epoch
retires old-key real producers and publishes a cover generation change on the
same runtime. The sender re-derives the remaining transfer under that epoch;
fixed lane timing continues with dummy tails. An unrelated generation notice
cannot authorize reuse of the same runtime without an actual PQ epoch advance.

## Room policy — 32 bytes

A room's policy is a fixed 32-byte record (magic `"P2RP"`) that pins the ML-KEM
suite, PIN mode, rendezvous mode, and the cover schedule. It is immutable after
first contact and hashed into the handshake transcript, so two peers that
disagree about it fail to authenticate rather than negotiating. Its canonical
base64url spelling is 43 characters — the same codec as the room capability,
which rejects non-canonical spellings so the final sextet's unused bits cannot
carry a watermark.

Scheduled cover has a hard floor: `cadence / (lanes × frames) >= 25 ms`.
Validate a schedule with `p2party.validateRoomPolicyV1()` before building a
policy rather than discovering the rejection at connect time.

## Peer-hosted room hops

`p2party/room` links carry two kinds of record on one ordered data channel,
each acknowledged by a 5-byte credit (`0x06 ‖ u32`), eight in flight:

| Tag    | Record         | Bytes                                            |
| ------ | -------------- | ------------------------------------------------ |
| `0x03` | cell root      | `0x03 ‖ root(64)`                                |
| `0x04` | cell           | `0x04 ‖ frame(65,490)`: one `encrypt` of a piece |
| `0x07` | control record | `0x07 ‖ u32 seq ‖ AES-256-GCM(piece) ‖ tag(16)`  |

A record is encoded (JSON, or a zero byte, a `u32` JSON length, the JSON
header and binary bytes) and split into pieces of at most 61,912 bytes:
`version(1) ‖ u32 total ‖ u32 offset ‖ bytes`. Sealed content
(`group-text`, `group-file`, `group-chunk`, `group-door`) travels in cells, so
its size is hidden; every other record in control records. The control keys
are the first 32 bytes of `exportSecret("p2party/one-room/hop-control/v1/" +
side)` for the offerer's and the answerer's direction; the nonce is
`0⁸ ‖ u32 seq` and the additional data `0x07 ‖ u32 seq`. A receiver accepts
only the next sequence number.

A sealed record's header lists one part per recipient,
`parts: [[memberDigest, envelope, capsuleBytes, bodyBytes], …]`, and its bytes
hold each capsule and body in that order. A text's body is
`key.seal(0, signedText)`; a file's manifest `key.seal(0, manifest)` and chunk
`i` `key.seal(i + 1, depth(1) ‖ path(64 × depth) ‖ chunk)`, under one key per
recipient. `targets` names the members a coordinator passes parts to. The
recipient's text receipt is `{kind: "group-receipt", from, to, id, envelope,
token}` with `token = key.receipt(["p2party/one-room/text-receipt", id])`;
a file's `group-file-have` and `group-file-ack` carry ranges `[[start, end), …]`
and a key token, and `group-file-receipt` a signature over
`["file-receipt", anchor, file, root, author, recipient]`.

Prekey control records carry their signatures as bytes:
`u16 length ‖ signature ‖ u16 length ‖ certificate signature ‖ batch`; a
batch's own signature slot holds one zero byte, since the record's signature
covers the batch's SHA-512.

## Room membership records

Version 6 (`ROLLING_VERSION`). Everything a member signs or hashes is the
UTF-8 JSON of an ordered array `["p2party/rolling-membership/v6", purpose,
…fields]`, hashed with SHA-512 where a digest is wanted; digests travel as
128 lowercase hex. No object-key order enters a signature or a digest.

A proposed change is `{roomId, parent, epoch, type, …, state}`: `parent` is
the head it extends, and `state` is the digest, purpose `state`, of the room
the change makes:

```
roomId, anchor, epoch, coordinator,
members:  [[identity, fingerprint, name or ""], …]   in joining order
arriving: [[identity, fingerprint, name or ""], …]   added, not yet seated
paused:   [[identity, fingerprint, name or ""], …]
retainSeats (boolean),
invitation or null, invitationParent or null, reusableInvitation (boolean),
door:     ["door", state, epoch, suite, locator commitment, door key, opener] or null
doorEntrants: [identity, …],
doorStale (boolean),
retired:     [identity, …]      identities that left for good, in order
retiredPins: [fingerprint, …]   their connection certificates
["message-policy", envelope suite, hop suite],
invitationGuest or null          the one-use link's added, unseated guest
```

An `add` of a newcomer puts it in `arriving`, and only a `seat` change
`{…, type: "seat", member, proof}` makes it a member: `proof` is the
member's signature over purpose `take-seat` and the fields
`[roomId, parent, epoch, member]`, so it is valid at one head only. An
arriving seat votes on nothing and counts toward no quorum; a `remove` of
one needs no disconnect evidence and retires its identity and certificate.
A paused member's `add` returns it to `members` directly.

A head is the digest, purpose `head`, of `[change, state]`, where `change`
is the digest of the change's own fields (purpose `transition`). A vote
signs `[head, voter, at]` and the next change names the head as its
`parent`. A member computes the state itself before it votes and whenever
it applies a certificate, and refuses a change that records another: a head
therefore commits to the whole room, and a verifier that trusts a head can
start there. The founding record's head is its anchor (purpose `genesis`).

## The door of an invitation link

A link's door uses the frames and the exchange below unchanged. Its values
come from the link's secret `S` (the 32 bytes its unpadded base64url
names) by `HKDF-SHA-512(S, salt = "p2party/link-door/v1", info, 32 bytes)`:
info `capability` gives the 32 bytes the locator is made from, exactly as a
typed door's capability (locator and commitment as in
[the one-room specification](one-room.md#21-keys-from-the-words)); `pin`
the door session's secret; `door-key` the seed of the Ed25519 door key. The
holder's hello presents the record `["door", "on", 1, suite, locator
commitment, door key, coordinator]`, which both ends derive and no head
certifies. The arrival's request is `{t: "request", kind: "join", knows}`
with the coordinator and head the link names; the coordinator's grant names
no door.

Known answer (`tests/room/linkDoor.test.ts`): for `S` = bytes `00…1f`, the
PIN secret is `1e2441b1…81e65d5c`, the locator `2b9b5c92…5304ac16`, its
commitment `a9047217…f402893f`, and the door key's public key
`629142b7…5c85b6b7`.

## The words-and-PIN door

Signaling protocol 8 frames (JSON, `protocolVersion: 8`, byte fields unpadded
base64url, the locator 128 hex) are those of
[the one-room specification](one-room.md#22-frames), plus the server's
`doorRefused {requestId, locator, reason}` and `doorAccept {knockId}`, which
the holder sends once the PIN handshake confirmed its key. `doorReplaced`
carries `doorKey`, the key of the socket that took the door: a holder treats
any key but the room's certified one as a squat.

A knock's `doorFrame` data is `kind(1) ‖ more(1) ‖ piece`: kind 1 is an
introduction (`signaling key(32) ‖ session identity(32)`), 2 a handshake
flight, 3 a session message (`root(64) ‖ frames`, uniform 65,490-byte cells)
and 4 a short record, unpadded, in one frame:
`0x04 ‖ u32 seq ‖ AES-256-GCM(bytes) ‖ tag(16)`, at most 16,361 bytes of
plaintext. The short lane's keys are the first 32 bytes of
`exportSecret("p2party/door/short/v1/" + side)` for the arrival's and the
holder's direction, with nonce `0⁸ ‖ u32 seq` and additional data
`0x04 ‖ u32 seq`; a receiver accepts only the next number, and at most 64
records. `more` is 1 when a record continues in the next frame. A knock
keeps 34 short records and 12 KiB free each way for candidates and the
outcome: a cell, or a short record above 1,024 bytes, is sent only if that
reserve still fits after it.

The exchange is the one every door runs (`linkExchange.ts`), as JSON:

1. arrival, in a cell: `{t: "request", kind: "join", knows?}` or
   `{kind: "return", seat, knows}`. `knows` is `{coordinator, head}`: the
   coordinator's identity and the head as the arrival's link names them, or
   as a returning member stored them;
2. holder, in a cell: `{t: "hello", door, sig, m}`. `m` is the
   coordinator's offer `{invite, prekey, proof?}`: the invitation link (room
   id, anchor, head, the coordinator's card and its description, without
   candidates) and the one-time admission prekey. `sig` is an Ed25519
   door-key signature over the session binding, then the JSON
   `["p2party/door-hello/v4", anchor, head, coordinator identity,
coordinator fingerprint, door epoch, locator commitment, door key,
opener]`, with the anchor, head and coordinator of the invitation in `m`:
   an offer that names anything else does not verify;
3. when the offer has `proof: {pieces}`: that many short records
   `0x01 ‖ index ‖ bytes` (at most 16,000 bytes each, 16 pieces), the
   successor's proof, which verifies by itself. `pieces: 0` says there is a
   successor and no proof to carry;
4. arrival, in a cell: `{envelope, capsule, body}`: its capsule for the
   prekey, once, and `body`, the first record of its sealed lane;
5. from here on every message between the arrival and the coordinator is a
   sealed record `0x02 ‖ u32 seq ‖ AES-256-GCM(message) ‖ tag(16)`, a short
   record at a door, each direction under its own key and counter. The
   first record each way is `{offer: digest}`, the hex SHA-512 of the JSON
   `["p2party/door/offer/v1", invite, prekey, proof pieces or null]`: the
   coordinator ends the exchange if the arrival was shown another offer,
   and the arrival uses nothing of the offer before the coordinator's
   record confirms it. Then the arrival's `{answer}`, each end's `{ice}` (a
   candidate line as the browser finds it, or `null` for no more) and the
   coordinator's `{joined: true}` or `{refused}`.

The sealed lane's keys are `HKDF-SHA-512` outputs of 32 bytes: the input
key is the capsule's content key's 64-byte receipt of
`"p2party/door/sealed/v1"`, the salt the SHA-512 of the JSON
`["p2party/door/sealed/v1", knock id, anchor, coordinator identity, hex
SHA-512 of the knock id's bytes]`, and the info `"p2party/door/sealed/v1/"`
followed by `arrival` or `coordinator`, the side that sends. The nonce is
`0⁸ ‖ u32 seq` and the additional data `0x02 ‖ u32 seq`; a receiver accepts
only the next number, so a holder that forwards can drop a record, which
ends the channel, and can read, alter, insert, reorder or replay none. A
capsule is accepted once, and each end has one reader.

A successor's proof is raw DEFLATE of the JSON `{genesis? | start?,
certificates, fresh}`, at most 160 KiB. It starts at the head the arrival
holds: for an arrival by link `start: {change, state}`, the change digest
and the state array of the head its link names (above), which must hash to
that head, or `genesis` when the link was made at the founding record; for
a returning member neither, since it stored the view. Then the certified
changes after that head, none skipped, and members' freshness signatures
over the offered head (below): all the coordinator holds when they fit,
otherwise the newest that make a quorum.
Between a holder and the coordinator the same messages travel as
`door-admit` and `door-reply` records (`{knock, seq}` and bytes, at most 64
records and 1 MiB each way, 48 unread) and `door-cancel`.

The door carries nothing else. The arrival's admission runs over the link
the offer and answer open, as for an invitation link: `welcome {genesis,
epoch, head, grant, fresh?}`, then `history-request {head, epoch, offset,
goal}` and `history-page` from the founding record (a returning member:
from the head it stored) to the invitation's head, then the arrival's
`proof`. For an arrival through a door, `fresh` is
`[{member, at, signature}, …]`: each a member's signature, with its
certified group identity, over `["door-fresh", anchor, head, epoch, door
epoch, door current, member, at]`. Members send theirs to the coordinator
as `door-fresh {head, member, at, signature}` when their head changes and
every minute while the room has a door to attest for: the typed door while
it is current, or the door of a certified invitation link. The arrival counts only signatures
of members of the head its verified chain reached, and needs at least half
of them, rounded up, each at most three minutes old with five minutes of
clock difference allowed.

A link's description is sent at once, without candidates, wherever a
carrier can take them after it: at a door and in an introduction as `{ice}`
above, and between members, whose descriptions travel in `signal` records
through a member both are linked to, as `candidate {from, to, via, token,
candidate}` through the same member. A link takes at most 64 candidates of
at most 512 characters; a relay candidate is left unused on a link that
must be direct. Only a code carried by hand waits for the browser to
finish gathering (8 s at most) and holds its candidates.

An invitation link names, after its lookup field (or `null`), the origins of
the signed directory where the room's door was served (or `null`): a newcomer
keeps their operators out of ICE from its first link on.

A `door-held {holder, epoch, origin, at, signature}` counts only from an
eligible holder of the current door epoch and only at an origin the signed
directory lists, or with an empty origin (the holder stopped). The
coordinator passes each verified one to the members whose links open later.
