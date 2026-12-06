# Wire format

Chunk geometry is defined in
[`packages/protocol/src/wire.ts`](../packages/protocol/src/wire.ts) and byte-matched in
`utils.h`. For what these frames do and do not protect, read the
[protocol-v4 security boundary](protocol-v4-security.md).

## Outer frame types

One tag byte leads every frame on a data channel.

| Tag | Name         | Size on the wire | Carries                         |
| --- | ------------ | ---------------- | ------------------------------- |
| 1   | `HANDSHAKE`  | step-dependent   | HELLO, CONFIRM, FINISH          |
| 2   | `CHUNK`      | 65,490 B         | one fixed application cell      |
| 5   | `PQ_CONTROL` | 65,490 B         | sparse-PQ OFFER / ADVANCE / ACK |

Tags 2 and 5 have equal payload lengths. The frame tags travel inside
WebRTC's DTLS transport; packetization, timing and total traffic remain
observable.

Tags 3 (receipt), 4 (scheduled cover), 6 (immediate pause and cancel), 8
(first cell with a prekey capsule) and 9 (prekey control) were the named
rooms' WebRTC frames. 0.24 removed the code that sent them; tag 7
was retired earlier. The WASM chunk opener still accepts a tag-8 cell until
its next rebuild.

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

## Room policy — 32 bytes

A room's policy is a fixed 32-byte record (magic `"P2RP"`) that pins the ML-KEM
suite, PIN mode, rendezvous mode, and the cover schedule. It is immutable after
first contact and hashed into the handshake transcript, so two peers that
disagree about it fail to authenticate rather than negotiating. Its canonical
base64url spelling is 43 characters — the same codec as the room capability,
which rejects non-canonical spellings so the final sextet's unused bits cannot
carry a watermark.

Scheduled cover has a hard floor: `cadence / (lanes × frames) >= 25 ms`,
checked by `validateRoomPolicyV1` in `packages/rendezvous/src/roomPolicy.ts` before a policy is
encoded.

## Peer-hosted room hops

`@p2party/rooms` links carry two kinds of record on one ordered data channel,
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

Known answer (`packages/rooms/tests/linkDoor.test.ts`): for `S` = bytes `00…1f`, the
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
