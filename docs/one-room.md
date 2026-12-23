# One room: design note and wire specification

Stage 2 of `research/plans/2026-12-02/08-one-room.md`. Written on 5 December 2026 against SDK `791aabe` (0.23.0), server `d86e42f` (signaling protocol 7) and site `bcfb015`. SDK 0.24.0-room.1 builds the SDK half of stage 4 and the content layer; [how the implementation refines this text](#implementation-notes-0240-room1) is at the end, with [the changes after the independent review](#after-the-door-review-0240-room2) and [who admits an arrival](#who-admits-the-arrival) as of 0.24.0-room.3.

There is one kind of room, and its members keep it. A room has several doors, and every door leads to the same certified member list. The words-and-PIN door is off by default. When it is on, one member holds it on a signaling server. The server stores that member's socket, and it never stores the member list.

For the current implementation, see [offline texts and room invitations](#offline-texts-and-room-invitations) and the [room API](room-api.md#offline-text-delivery).

## 1. What this builds on (verified on 5 December)

- **Words to keys** (SDK `packages/rooms/src/oneRoomKeys.ts`, formerly `src/namedRoom.ts`): a two-word name and four PIN words, with an optional fifth check word. Argon2id (64 MiB, two passes) is salted by the name, then HKDF-SHA-512 gives `capability` and `pin`.
- **Locator** (SDK `packages/rooms/src/oneRoomKeys.ts`, formerly `src/utils/roomLocator.ts`): the 64-byte SHA-512 of the capability, the only room value an operator sees.
- **PAKE** (SDK `handshakeCore.ts`): CPace inside the 3DH + ML-KEM handshake. `session.ts:270` runs it over any transport with `mode: "pin"`.
- **Online-guess limiter** (SDK `roomPinAttempts.ts`): 30 failures per 5 minutes.
- **Directory** (SDK `directory.ts`): signed descriptors and `pick`.
- **Relay grants** (server `relay/signaling.ts`, `relay/grants.ts:21`): 32,000 B/s for 900 s.
- **Member list** (site `rollingGroupMembership.ts`): the genesis certifies `messagePolicy`. Proposals are `add` (only the coordinator grants, `:230-245`), `remove` (`retain` means pause), `handoff` and `invitation`. A majority certifies each change.
- **Transport** (site `dynamicGroupTransport.ts`):
  - links exist only between a member and the coordinator or a backup (`:1331`);
  - an `allowDirect:false` member refuses direct offers (`:1608`);
  - fan-out sends one capsule per forwarded target (`:2980-3020`);
  - a pause carries the coordinator's signed disconnect (`:1983-1999`);
  - a return is matched to the paused seat (`:3942-3972`).
- **Envelopes, carrier, operator's eye**: SDK `groupEnvelopes.ts`, site `groupEnvelopeSession.ts`, `groupIntroduction.ts` (`meetGroup`) and `e2e/netlab/operator-view.mjs`.

**Terms.**

- **Door holder**: the member whose signaling socket holds the door.
- **Arrival**: a browser that typed the words.
- **Coordinator**: the member that grants additions.
- **Private member**: a member who came in by a link, a live contact or a member-run door, and never held the door.
- **Contacted**: a browser has contacted operator O for room X once, in this page session, it opened a connection to one of O's hosts for X.

## 2. Door registration (signaling protocol 8)

### 2.1 Keys from the words

The words and the Argon2id parameters stay as they are. The domains change: `capability` and `pin` use `p2party/one-room/v1`.

- `locator = SHA-512("p2party/one-room/locator/v1\0" ‖ hex(capability))`, sent as 128 hex.
- `locatorCommitment = SHA-512("p2party/one-room/locator-commitment/v1\0" ‖ locator)`.

The locator depends on the PIN. A wrong PIN therefore finds no door and never reaches the PAKE (open question 1). The check word catches a mistyped PIN before any request is sent.

### 2.2 Frames

The server speaks protocol 8 only. Every frame is JSON and carries `protocolVersion: 8`. Byte fields are unpadded base64url. Login, `ping`, `pong` and the relay frames keep their v7 shapes. The v7 room mesh is removed: `room`, `roomId`, `peers`, `peerConnection`, `connection`, `description`, `candidate`, `leaveRoom`, `roomLeft` and `peerLeft`.

| Frame                      | Direction           | Fields                                                                 | Server action                                                                            |
| -------------------------- | ------------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `doorOpen`                 | holder → server     | `requestId`, `locator`, `doorKey` (Ed25519), `proof`, `replace?: true` | see the rules below                                                                      |
| `doorOpened` / `doorHeld`  | server → holder     | `requestId`, `locator`; `doorHeld` adds the holder's `doorKey`         |                                                                                          |
| `doorReplaced`             | server → old holder | `locator`                                                              |                                                                                          |
| `doorClose` / `doorClosed` | holder ↔ server     | `requestId`, `locator`                                                 | forget the door and its key at once                                                      |
| `doorKnock`                | arrival → server    | `knockId` (16 random bytes), `locator`                                 | limits (3.3); no door: `doorAbsent`; else `doorKnocked {knockId, locator}` to the holder |
| `doorAbsent` / `doorBusy`  | server → arrival    | `knockId`, `retryAfterSeconds`                                         | forget the knock                                                                         |
| `doorFrame`                | either end          | `knockId`, `seq` (0–63), `data` (≤ 16 KiB)                             | forward between the two sockets; ≤ 64 frames and 256 KiB each way                        |
| `doorEnd`                  | either end          | `knockId`, `reason`: `done`, `refused`, `busy`, `gone`                 | forward, count `refused`, forget the knock                                               |

**`doorOpen` rules.**

- `proof` is a `doorKey` signature over `"p2party/door-open/v1\0" ‖ host ‖ "\0" ‖ challengeId ‖ "\0" ‖ locator ‖ "\0" ‖ requestId`.
- A free locator is registered.
- If the door is held, or in its grace period, under the same key, the server answers `doorHeld`. With `replace`, it swaps the holder instead and sends the old one `doorReplaced`.
- A different key gets `doorHeld` while the door is held or in grace.
- A socket holds at most 16 doors.

### 2.3 What the server stores, and for how long

Door state is in three UNLOGGED PostgreSQL tables (p2party-server `src/door/store.ts`; its README, "What the server stores"), which reach no WAL, replica or base backup, and which crash recovery empties. None holds a locator: a door is keyed by `HMAC-SHA-512(day key, locator)`, the day key derived from `DOOR_TAG_SECRET` and the UTC day, and rows of an earlier day are swept.

- **Door:** `tag → {holder's worker, host and socket, doorKey, since}`, renewed every 5 s by the holder's worker while its socket is open.
- **Grace:** after that socket closes, or its worker stops renewing the row, `tag → doorKey` for 120 s, then nothing.
- **Knock:** `knockId → {door, the arrival's worker and socket, open or accepted}`, until `doorEnd`, until a socket closes, or for 60 s.
- **Signal:** a knock or frame for a worker on another host, until that worker drains it, at most 60 s.
- **Admission buckets:** the existing per-source buckets (least recently used dropped).

An admitted arrival is in no table: its worker remembers the admission with the arrival's socket and forgets it when the socket closes. There is no member list, no `Peer`, `Room` or membership row for door sessions, and no locator in any table or log. Relay grants keep their existing PostgreSQL rows for 900 s. A door session's grant principal is an Ed25519 account key the worker draws, and keeps in memory only, for each door socket when it first asks for a grant (`DoorRelayAccount`, p2party-server `src/door/relayIssuer.ts`): the grant rows hold only `SHA-512("p2party/relay/account/v2\0" ‖ hex(public key))`, which names no door, locator, tag or address.

Workers forward knocks and frames to the holder's worker: a sibling on the same host over the sibling link (p2party-server `src/siblings.ts`), in order; a worker on another host, or a sibling whose link is down, through a `DoorSignal` row and a notification on its own channel. A worker that dies stops renewing its doors' rows, which turn into graces; their holders reopen them (section 5).

## 3. Arrival

### 3.1 Sequence

1. **Knock.** Join derives the keys, ranks instances with `pickForRoom` (section 5), logs in with a fresh Ed25519 key and knocks.
2. **Door session.** Arrival and holder run it (3.2) over `doorFrame`. The holder sends `hello`: the room anchor, the door record and a `doorKey` signature over the transcript hash.
3. **Request.** The arrival sends `request {join}` or `request {return, seat}`.
4. **Invitation.** A holder that is not the coordinator forwards the request in-band (3.4). The coordinator answers with today's signed `DynamicGroupInvite`, plus a one-time admission prekey in the envelope advert entry format (`id ‖ X25519 ‖ ML-KEM-1024 ‖ HQC-5`).
5. **Sealed answer.** The arrival seals its `DynamicGroupAnswer` to that prekey in the envelope capsule format, with `from = SHA-512(knockId)`. The holder relays it but cannot read it.
6. **Vote.** The coordinator's `add` grant records `via: "door"` and the door epoch. Members vote for it only if the door record at that head is `on`.
7. **First link.** The arrival's first WebRTC link goes to the coordinator. With `useStun: "auto"` it first looks at the browser's own candidates without a STUN server (plan 06, Task 3a); with no public address among them it builds the link again with the room's lookup servers, which include the door operator's when the application's `confirmContactedLookup` allows them (0.24.1, below). TURN follows R1.
8. **Joined.** After `joined`, the arrival checks the certified chain: an `add` for its card at a head whose door record holds its locator's commitment and the `doorKey` that signed `hello`. It sends `doorEnd {done}`.
9. **Close.** The arrival links to other members through the coordinator, following R2. Once it is admitted and authenticated to the coordinator, it closes the signaling socket.

A paused member returns the same way. Its proof of presence is the hop handshake with its certified identity and pinned certificate, as today.

### 3.2 Door session

- **Session:** `createSession` from `@p2party/session` with `mode: "pin"`, `pin` from 2.1 and `pqMode: "hybrid-mlkem1024"`. The arrival is the initiator.
- **Binding:** `channelId = "p2party/door/v1\0" ‖ origin ‖ "\0" ‖ locator ‖ knockId`. Each fingerprint is the first 32 bytes of SHA-512 of that side's signaling key.
- **Wrong PIN:** key confirmation fails, and the holder sends `doorEnd {refused}`.
- **After the handshake:** every frame is a session message. The server sees sizes and timing, never descriptions.

### 3.3 Online-guess limits

Only someone who knows the locator can knock: a person with the words, or the operator and whoever it tells. Each knock tests one guess of the 44-bit PIN.

- **Server:**
  - 10 knocks a minute per source (IPv4 address or IPv6 /64), 60 per /24 or /48;
  - after 3 refusals in 10 minutes, a source waits 500 ms × 2^(n−3), up to 5 minutes, before each knock to any door;
  - per door: 4 knocks at once and 30 a minute, then `doorBusy`.
- **Holder:** the `roomPinAttempts` window, scoped to the locator: 30 refusals per 5 minutes, then `doorEnd {busy}` until the window ends. Arrival keys are fresh, so the per-identity backoff does not apply. A confirmed PIN gives its place back, but an admission that then ends without a valid answer to the room's offer is charged after all (0.24.0-room.5). A link's door keeps no such window, only the bound of two knocks in flight: its 256-bit secret is not guessed.
- At the holder's limit an attacker gets 8,640 guesses a day, which means 2.8 million years on average to find the PIN.

### 3.4 In-band forwarding when the holder is not the coordinator

There are three new binary group records, with JSON headers like `group-file`:

- `door-admit {knock, seq}` + bytes, holder → coordinator;
- `door-reply {knock, seq}` + bytes, coordinator → holder;
- `door-cancel {knock}`, either way.

They travel on the holder's link to the coordinator, which every member has. The holder learns the request kind, the invitation and the outcome. It never sees the arrival's description, because the answer is sealed (step 5).

## 4. Door policy and handoff

### 4.1 The certified door record

There is a new proposal type `door`, voted like `invitation`. The genesis carries it when the switch is on at Create.

```ts
type DoorRecord = {
  state: "on" | "off";
  epoch: number; // +1 on every change
  suite: "p2party/door/v1/cpace-ristretto255-3dh-mlkem1024";
  locatorCommitment?: string; // when on
  doorKey?: string; // Ed25519 public key, when on; fresh each time the door turns on
};
```

Every member validates each record:

- the suite is known;
- the key is well-formed;
- the epoch rises by one;
- `on` has a key and a commitment, and `off` has neither.

An unknown suite makes the member leave with an explanation, with no fallback.

**Turning the door on or off.** Only the coordinator turns the door on, and it holds the door (0.24.0-room.5): turning it on exposes the holder to the operator and the coordinator to everyone who enters by it, so the change names the coordinator as `by` with its consent, and every verifier refuses one that names anyone else. Any member may turn it off.

- **On:** creates a fresh `doorKey` and freshly generated words, every time (open question 2; [what the locator gives away](#what-the-locator-gives-away)). The private key goes only to eligible holders, in a sealed `door-key` control record.
- **Off:** once it is certified, the holder sends `doorClose`.

### 4.2 Who may hold the door, and handoff

Two kinds of member are eligible: the member who turned the door on, and members who entered through it. All of them have already contacted the operator, so holding the door adds their online times and nothing else (open question 3). A private member is never eligible. There is no setting.

Eligible online members are ranked by `SHA-512(anchor ‖ door epoch ‖ identity)`, lowest first. The holder tells them in-band, `door-held {epoch, origin}`, signed with its group identity.

- **Graceful.** The holder sends `door-pass` to the next-ranked member, which opens with `replace: true`. The old holder receives `doorReplaced` and closes its socket.
- **Socket lost.** The next-ranked member reopens the door after it observes the holder's link loss, the same evidence that pauses a seat. Within the 120-s grace only the certified key can take the door.
- **Partition.** The holder is still on the server but lost to the room. The successor uses `replace: true` only once the holder's pause is certified.
- **No eligible member online.** The door closes and the room carries on. The record stays `on`, and the first eligible member to return reopens the door with no tap.
- **Squatting.** A member that receives `doorHeld` with an uncertified key shows "Another browser holds this room's door" and stands aside (open question 4). A first-time arrival cannot tell a squatter's room from the real one. That is a limit of any door opened by words alone.

## 5. Room-to-instance selection

```ts
export function pickForRoom(
  directory: readonly ServerDescriptor[],
  role: "signal",
  locator: Uint8Array,
  down?: ReadonlySet<string>,
): ServerDescriptor[]; // ranked, best first
```

- **Score:** `SHA-512("p2party/pick-for-room/v1\0" ‖ locator ‖ utf8(origin) ‖ "\0" ‖ utf8(operator.key))`, compared as unsigned big-endian. Only verified descriptors with `roles.signal` take part, once per origin, and origins in `down` are skipped.
- **Holder:** opens at rank 0. If login fails within 6 s, or after two `1013` refusals, it marks the origin down for 10 minutes and tries the next rank.
- **Arrival:** knocks at ranks 0, 1 and 2. If none answers, it shows "Nobody who can let you in is online now. This page keeps trying." and repeats every 30 s for 10 minutes. Each probed operator learns that someone looked for the locator.
- **Instance death:** the holder marks the instance down and reopens at the next rank with the same `doorKey`. The new instance has no grace state for the door, so the first `doorOpen` wins. Arrivals find the door at rank 1. Only the dead instance's doors move, about 1/N of them. Holders move back at their next reconnect.
- **Capacity:** with doors, an instance holds one socket per room with its door on, plus knocks that last at most 60 s.

## 6. R1 and R2 as checkable rules

**R1.** A browser that has not contacted operator O for room X asks O for no lookup or relay for X, gathers and selects no relayed candidate, and selects no path to an address O publishes as its relay's. That covers STUN, TURN, and relayed candidates that other members offer from O. A member it links to directly learns its address anyway; a malicious one could route its own end through O's relay to show that address to O, which the browser cannot see (see "R1, for every member and every link" below); per-grant peer scoping in coturn is the later backstop.

- A browser gathers candidates from O's lookup or relay only after it has contacted O.
- It offers an O relay candidate on a link only when the other end's signed link setup lists O in `contacted`.
- It drops remote relay candidates from operators it has not contacted.
- **Fallback:** if no path is left, its traffic goes through the coordinator, which forwards envelopes. An arrival that cannot reach a private coordinator within 10 s links to the holder, which forwards for it (open question 7). Both have contacted O, so O's TURN is allowed on that link.

**R2.** A member with `allowDirect:false` holds WebRTC links only to the current coordinator. Its descriptions go to the coordinator only, and at a door they are sealed (3.1, step 5).

**Tests.** The operator's-eye harness gains a role `signal`, and it records `relay` traffic per operator. The lab runs the door's signaling as operator A and the introduction stores as operator B, as in the two-operator lab of plan 01, Task 7b, Step 4. If one operator ran both, L1 would legitimately have contacted it. The mixed room has creator C and holder H, PIN arrivals P1 and P2, and private members L1 (by link) and V1 (by live contact).

- **R1, operator's view:** for A, `seenBy` is empty for L1 and V1. For B, L1 shows only `gateway`, `store` and `lookup`, and V1 shows nothing.
- **R1, browser:** the ICE servers of every `RTCPeerConnection` on L1's and V1's pages, and every remote candidate they apply, name no host or address of the door operator.
- **R1, packets:** the hub captures zero datagrams and zero connections from L1's or V1's namespace to the door operator's addresses.
- **R2, browser:** with L1 at `allowDirect:false`, no description or candidate that P1's or P2's pages apply contains an address of L1's namespace.
- **R2, packets:** the hub captures no packet between L1's NAT and the NATs of P1, P2 or H. L1 exchanges packets with the coordinator only.

## 7. The content layer: one, not two

**Decision: group envelopes.** Named per-message prekeys retire together with named rooms.

**Measurements.** All on an Apple M2 Max with SDK 0.23.0, Bun 1.4.5 and Chromium 159.0.8154.6:

- SDK tests `namedPrekeys.test.ts` and `groupEnvelopes.test.ts`: 40 pass.
- Site `tests/dynamicGroup.browser.mjs` (`--coordinator-path`, `--direct-path`, `--reload`), run from a `git archive` of site master. The site itself was not edited. The byte counts come from a copy of that file with two additions: a byte counter on `RTCDataChannel.prototype.send`, and a scenario in which three members exchange 20 texts of 39 B and then a 1 MiB file.
- `e2e/named-room.mjs` with `P2PARTY_ROOM_PROFILE=1`, three runs on a local stack: server master on port 53201 and a throwaway PostgreSQL on 55481.

|                                              | Named per-message prekeys                                                                                                                 | Group envelopes                                                                                                                                                                                  |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Through a forwarding member                  | **No.** The capsule and message keys depend on the pairwise handshake exporter, so a forwarded member needs a tunnelled pairwise session. | **Yes.** The forwarder carries the body once and one capsule per target, and can open neither.                                                                                                   |
| Short text, bytes per recipient              | 74,311 B direct, 74,337 B relay: one 65,490-B cell plus 8,821–8,847 B of adverts                                                          | as built on the site: 216 KB, all direct in a room of three; 249 KB with one member behind the coordinator. Every record is its own 65,490-B frame on each hop (`volunteerChannels.ts:366-391`). |
| Post-quantum bytes per recipient per message | 15,989 + 8,805 refill                                                                                                                     | 16,089 + 8,837 refill                                                                                                                                                                            |
| 1 MiB to 2 recipients, sender's upload       | about 2 × 1.32 MB                                                                                                                         | 1.84 MB measured, 0.54 MB of it hop framing; the coordinator sends the second copy                                                                                                               |
| Send, encapsulation precomputed              | 0.12 ms                                                                                                                                   | 0.12 ms (one recipient)                                                                                                                                                                          |
| Delivery, loopback                           | text visible 188–190 ms, reply 101–115 ms (through the UI)                                                                                | text 25–56 ms (API); 10 texts 194–275 ms; 1.5 MB confirmed 314–325 ms                                                                                                                            |
| Reload                                       | durable outbox; both re-authenticated 216–220 ms after refresh; reply 102–105 ms                                                          | re-seal: 6 texts in flight arrived once, 3.06–3.07 s after the reload                                                                                                                            |
| Resume                                       | only the missing cells, under a new prekey                                                                                                | the stored job's unacknowledged writes                                                                                                                                                           |
| Receipts                                     | 65-B tokens, durable                                                                                                                      | signed records via the coordinator, one 65,490-B frame each per hop                                                                                                                              |
| Scheduled cover                              | implemented, direct paths only                                                                                                            | uniform hop frames, no scheduler                                                                                                                                                                 |
| Code                                         | `namedPrekeys.ts` 901 lines + 150 lines of frame helpers; its commits added about 2,370 lines of `src`                                    | `groupEnvelopes.ts` 1,042 + site `groupEnvelopeSession.ts` 1,118                                                                                                                                 |

**Why envelopes.**

- **Blind relay.** R2 members, and most members of rooms of five or more, are reached through the coordinator. Only envelopes let it forward blind.
- **One upload.** A file is sealed once, so the sender uploads it once however many recipients sit behind the coordinator.
- **Same cost per recipient.** Both spend about 25 KB of post-quantum material per recipient, and both seal in 0.12 ms.

The site's carriage, not the envelope, causes the 3× bytes and the slow reload. Stage 3 replaces that carriage with the named side's machinery:

1. **Cells.** The 0.23.0 geometry stays: 65,490-B cells, a first cell carrying one capsule (16,089 B) and 41,306 real bytes, and later cells of 55,721 B. A hop to a forwarder starts with capsule cells, three capsules per cell, then carries the body once. The body is sealed once (`key.seal(index, …)`). Each hop's session encryption makes the same body cell look different on every hop.
2. **Control records.** Adverts, receipts and stock requests travel as unpadded authenticated frames under a key exported from the hop session, as named adverts do now. In a scheduled room they take cover slots.
3. **Delivery.** One durable outbox in the SDK database, a Merkle root per message and OPFS writes at chunk offsets. Resume sends only the missing chunks, re-sealed to a fresh prekey of the recipient that reloaded.
4. **Receipts.** `receiptKey = HKDF-SHA-512(that capsule's wrap input, info = "p2party/one-room/receipt/v1" ‖ messageId ‖ recipient, 64)`. A token is the first 64 bytes of `HMAC-SHA-512(receiptKey, root ‖ u64(index) ‖ leaf)`. A forwarder cannot forge one. Up to 64 tokens fit in a frame.
5. **Author signature.** The author's per-instance ML-DSA-65 delegate signs `(messageId, root)` once per message.
6. **Prekey pools.** Pools stay at 7 on a direct link and 2 through a forwarder or TURN, refilled at half, with encapsulations precomputed. A message waits only when a pool is empty.

## 8. Carriers and Join

```ts
export interface IntroductionCarrier {
  send(message: Uint8Array): Promise<void>;
  receive(signal: AbortSignal): AsyncIterable<Uint8Array>;
  close(): void;
}
export type CarrierHint =
  | { via: "stores" } // invite link: blind stores, later mailbox + forwarder (plan 06, Tasks 5–6)
  | { via: "live" } // a member already in a session with the newcomer (plan 06, Task 4)
  | { via: "door"; origin: string } // words and PIN
  | { via: "node"; card: Uint8Array }; // member-run door (plan 06, Task 7), later
export function meet(
  carrier: IntroductionCarrier,
  role: "host" | "guest",
  capability: Uint8Array,
): Promise<PeerLink>;
```

The door carrier is made of three parts: the door session, the holder's forwarding and the sealed answer. Every carrier runs the same invite, answer and "joined" exchange, and passes one conformance test over in-memory fakes. The hand-carried and volunteer paths stay in the offline reader only (plan 06, Task 10).

**Join** is one field.

- A link that decodes as an invitation is routed by its `CarrierHint`.
- Two words bring up the PIN field. The PIN is never part of a link.
- Words plus a PIN go to the door: derive the keys, run `pickForRoom`, knock.
- Anything else shows "This is not a room link or a room name." and sends nothing.

## 9. What each party learns

| Party                  | Link (stores)                                                                                                                                    | Live contact                      | PIN door                                                                                                                             | Member-run door (later) |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ----------------------- |
| Signaling operator     | nothing                                                                                                                                          | nothing                           | the holder's IP address, online times and locator; each arrival's IP address and time, the locator, the PAKE outcome and frame sizes | nothing                 |
| Introduction operator  | newcomer's and coordinator's IP addresses, the time, and that they were paired (plan 06, E2)                                                     | nothing                           | nothing                                                                                                                              | nothing                 |
| Door holder            | —                                                                                                                                                | —                                 | knock times and outcomes; the arrival's card once certified                                                                          | —                       |
| PIN entrant            | —                                                                                                                                                | —                                 | the member list; IP addresses of members it links to, never an R2 member's                                                           | —                       |
| Private member         | the member list; IP addresses of members it links to                                                                                             | same                              | same                                                                                                                                 | same                    |
| Forwarding member      | author, targets, envelope IDs, sizes, times; no content                                                                                          | same                              | same, plus admission frame sizes                                                                                                     | same                    |
| TURN operator          | both ends' addresses, only on links where both ends contacted it                                                                                 | —                                 | same                                                                                                                                 | —                       |
| Lookup (STUN) operator | the public address and time of each member that uses it: a lookup the room names, or the introduction operator's once its introduction ran there | same, for a lookup the room names | same, plus the door operator's for an arrival or a holder that reached that door, when the person agreed to it (0.24.1)              | same                    |
| Node operator          | —                                                                                                                                                | —                                 | —                                                                                                                                    | arrivals' IP addresses  |

A STUN server sees a browser's public UDP address, which can differ from the address its WebSocket or HTTPS connection to the same operator came from: a proxy, or a VPN that carries only some traffic, shows the operator two addresses ([RFC 8828, section 3](https://www.rfc-editor.org/rfc/rfc8828.html#section-3)).
**Collusion.**

- **Signaling with introduction operator** (both p2party today): everyone who entered by PIN or by a stores link. Live-contact and member-run arrivals stay unseen (R1).
- **Signaling operator with a PIN entrant:** the identities and addresses of the members that entrant links to. Not R2 members, and not private members it has no link to.
- **Signaling operator with any member:** the room and its member list, but no address of an R2 member, or of a private member the colluder has no link to.

## 10. Retirement

There is no backward compatibility.

- **SDK.** `joinNamedRoom` is removed, along with the named mesh, frame types 8 and 9, `namedPrekeys.ts` and the `v5.` links with their 24-word invitations.
- **Server.** Protocol 8 drops the v7 mesh frames. Its migration drops `Room` and the named membership tables, with their retention sweep.
- **Old links.** The one room uses chain version 6. Links to v5 groups and to named rooms show the existing retired notice before any network request.
- **History.** Old message history stays in the browser, unread, until the person chooses Delete local data.
- **Words.** A door never reuses the words of an old named room, and a typed name never creates a room. Every door gets freshly generated words when it is turned on (decided 5 December, after the door review).

## 11. Site views after the cutover

1. **Home / Join:** one field and the PIN field (section 8).
2. **Create:** a prefilled name and one switch, off by default: "Let people join with words and a PIN — our server will see you and anyone who joins that way." It opens the room with its link shown.
3. **Guest before joining:** at most two lines and Join. The first-time tap stays (plan 06, Task 2).
4. **Arrival by words:** "Finding the door…", "Checking the PIN…", "The room is confirming you…" or the "Nobody who can let you in is online now" line.
5. **Room** (`/r/#…`): header, messages, composer, files and pending transfers. Every member sees the same page.
6. **Invite panel:** the link and QR, plus the words and PIN while the door is on.
7. **Room settings:** the name, the door switch ("Waiting for members to confirm" until it is certified), Leave, and under Advanced "Hide my address from other members" (R2).
8. **Members:** the list, with paused seats shown as "away", and Verify identity.
9. **Your rooms:** one kind of entry.
10. **Retired notices.**

Deleted: `NamedRoomInvitation`, the named PIN prompts, `PrivateGroupDialog`, `PrivateGroupMessages`, the dialog half of `RollingPrivateGroup` and the named Connect dialog.

## 12. Acceptance tests, stages 3 to 6

**Stage 3: SDK room module.** Every test passes in CI and on the local stack.

- **R3.1** The site's membership, election, liveness, envelope and wire tests move to `tests/rooms/` and pass.
- **R3.2** Rooms of 2, 3, 4 and 8 members: every member displays every text, and the SHA-512 of a 1 MiB file matches.
- **R3.3** Room of three, C behind coordinator B: B's records carry no plaintext; each record B forwards holds one capsule; a receipt token that B alters is rejected.
- **R3.4** 20 texts of 39 B:
  - all direct: at most 80,000 B on the wire per recipient per text, refills and receipts included;
  - with C behind B: at most 80,000 B per recipient per hop.
- **R3.5** A 1 MiB file to two recipients through the coordinator: the sender uploads at most 1.40 MB.
- **R3.6** Twenty texts within one second: none waits longer than one refill.
- **R3.7** A recipient reloads with 6 texts in flight. Each text arrives once, in order, within 1 s of the recipient's hop session authenticating.
- **R3.8** The sender reloads at 50 % of a file. Only the missing chunks are sent.
- **R3.9** The coordinator's tab closes. A successor is certified, and the next text reaches everyone within 35 s.
- **R3.10** A paused seat returns through members with the same identity.

**Stage 4: PIN door.**

- **R4.1** Server unit tests:
  - frame limits: 16 KiB, 64 frames, 256 KiB, 60 s;
  - `doorHeld` for a different key, and a swap on `replace` with the same key;
  - during the grace only the same key opens the door, after it any key;
  - `doorClose` forgets the door at once.
- **R4.2** After a session with 10 knocks, PostgreSQL has no new row outside `p2party_relay`. 121 s after the holder closes, the worker's door and grace maps are empty (test hook).
- **R4.3** With `SIGNALING_WORKERS=2`, the holder on worker 1 admits an arrival on worker 2, and no `PendingSignal` row is written.
- **R4.4** Wrong PIN:
  - the knock ends with `doorEnd {refused}`;
  - after three refusals, the source's next knock waits at least 500 ms;
  - 30 refusals in 5 minutes make the holder answer `busy`.
- **R4.5** Holder ≠ coordinator: the arrival is admitted. The holder's log shows `door-admit` and `door-reply`, and none of the answer's plaintext.
- **R4.6** Handoff:
  - graceful: the next member holds the door within 2 s;
  - socket killed: the door is reopened within the grace, after the pause evidence;
  - no eligible member online: the door closes and reopens when one returns;
  - a squatter's key: `doorHeld` and the warning.
- **R4.7** With the door record `off`, door grants are refused and get no votes. A tampered record breaks the chain.
- **R4.8** `pickForRoom`: fixed vectors. Over 10,000 locators from a fixed seed and 5 instances, removing one instance moves 20 ± 1 % of rooms, all of them rooms that ranked it first.
- **R4.9** Two instances with different operator keys, on ports above 5000: killing the door's instance moves the door, and a new arrival is admitted within 20 s.
- **R4.10** With the 4 December harness extended to protocol 8, 1,000 rooms with the door on hold 1,000 sockets, at most 16 KiB each when idle.
- **R4.11** The five R1 and R2 checks of section 6.

**Stage 5: site cutover.**

- **R5.1** The views of section 11 at 320, 390 and 1366 px, with word counts no higher than stage 1's.
- **R5.2** Create with the switch off makes no request to any signaling host.
- **R5.3** Old links and old named rooms show the retired notice with zero network requests.
- **R5.4** Two fresh browsers that type the words of a room whose door is held reach that room.
- **R5.5** The `named-room.mjs` scenarios pass against the PIN door: text, file, refresh, expired session and Leave.

**Stage 6: verification.**

- **R6.1** Operator's eye, for each door (stores link, live contact, PIN door):
  - `darkMembers` contains every live-contact entrant and every private member of the mixed room;
  - `linkedPairs` computed from the signaling operator alone links no private member.
- **R6.2** Physical devices on independent networks: two phones on different mobile carriers and a laptop on home Wi-Fi. Join by link and by PIN, then an R2 member, a reload, a coordinator handoff and a door handoff. Each result names its networks.

## 13. Open questions for the owner

1. **PIN and locator.** Plan 08 says a mistyped PIN fails at the PAKE. Today's derivation, kept here, makes the locator depend on the PIN, so a wrong PIN finds no door. A locator made from the name alone would let anyone with the two words probe whether a door exists and when its holder is online. Keep today's derivation (recommended)?
2. **Words when turning the door back on.** Reuse the previous words, or issue new ones?
3. **Who holds the door.** Holders are PIN entrants and whoever turned the door on, automatically, so the operator sees their online times. Accept that, or make holding opt-in, which adds a setting?
4. **Squatted door.** Should members only warn, or propose new words automatically?
5. **Scheduled cover.** Per-hop cover in stages 3–6, or later?
6. **Door session.** It is CPace + 3DH + ML-KEM-1024, without HQC-5, because it carries an admission and no message content. Acceptable?
7. **Holder as forwarder.** When the arrival cannot reach a private coordinator, it links to the holder, which sees its address. Acceptable?
8. **Limits.** Keep the numbers in 3.3?
9. **Server scope.** Protocol 8 removes the named mesh and writes no identity row for door sessions. Doors on one origin served by several hosts would need a PostgreSQL table. Confirm both.

## Implementation notes (0.24.0-room.1)

Where the SDK refines or departs from the text above, as built on branch `feat/room-door` against the server's `feat/signaling-v8-door`:

- **Protocol 8 endpoint.** The server speaks protocol 8 on `/ws`. It adds `doorRefused {requestId, locator, reason: "proof" | "limit"}`, and `doorAccept {knockId}`, which the holder sends once key confirmation succeeded: only an accepted knock that ends `done` is not counted as a guess, and only an accepted arrival may draw relay grants.
- **pickForRoom** ranks the highest score first, as the server's reference does (the text does not say which end ranks first).
- **Door session binding.** `channelId` is UTF-8 `"p2party/door/v1\0" ‖ origin ‖ "\0" ‖ locator ‖ knockId` with the knock id in its base64url form. Before the handshake the two ends exchange their signaling key and a fresh session identity in an introduction frame; both are bound into the handshake. The SDK session exports no transcript hash, so the hello's door-key signature covers SHA-512(`"p2party/door-hello/v1\0"` ‖ channelId ‖ arrival key ‖ holder key) and the door record.
- **Consent.** The door record names the member that turned it on (`by`), and an open record carries that member's signature over the record at its position; a PIN entrant becomes an eligible holder only with its own signature over the door record of its admission (`holding` in its add proposal). Eligible holders are the opener and the consenting entrants of the current door epoch. Holder ranking hashes `anchor ‖ "\0" ‖ epoch ‖ "\0" ‖ identity` as UTF-8.
- **Door secrets.** The opener or the holder gives every member the words (for the invite panel) and every eligible holder the door key, each sealed to that member alone (`group-door`).
- **Announcements.** `door-held` and `door-pass` are signed by the holder and accepted only from eligible holders of the current epoch; a pass is used once and within a minute. Hosts to keep out of ICE come from the signed directory entry of the announced origin.
- **R1.** A member keeps every operator that served the room's door in any epoch it has seen out of its lookup servers for the life of the room, unless it entered through that operator or held the door there. Until the directory names the hosts, it uses no lookup server. Group links carry no TURN, so the door's relay grants are not used, and the arrival's fallback to a holder that forwards for it is not built.
- **Holder limit.** An attempt reserves its place in the five-minute window before the handshake and gives it back only after key confirmation; at most two handshakes run at once.
- **Content layer.** The owner's rule of 5 December replaces section 7's shared body: every text and file is sealed per recipient, a file chunk by chunk with a signed, salted plaintext Merkle root. Receipt tokens derive from the recipient's content key rather than the capsule's wrap input (with one key per recipient they have the same holders). Texts stay signed by the member's group identity, not by a per-message ML-DSA delegate. Chunks are 59,392 bytes and are stored by file id and index in the origin-private file system or the reload store. Prekey batches carry one signature, the record's.
- **Paths.** A member that hears another through the coordinator while it holds a live link to it probes the link; a direct answer keeps it direct for 30 s.

## After the door review (0.24.0-room.2)

An independent review of the door (research report `2026-12-05-door-security-review`) found thirteen problems. The SDK half is fixed as follows; the server fixes the day rollover and the limits it found on its side.

### What the locator gives away

The locator is `SHA-512` of a capability that Argon2id (64 MiB, two passes, salted by the name) derives from the name and the PIN. Every operator that sees it, by holding a door, receiving a knock or probing a rank, holds an **offline verifier for the name and the PIN**: it can test guesses without asking anyone.

- Generated words carry 66 bits: 22 for the two-word name and 44 for the four PIN words. An operator that knows nothing tries about 3.7 × 10¹⁹ guesses on average; one that knows the name, 8.8 × 10¹² (half of 2⁴⁴), each an Argon2id run of 64 MiB.
- Door words are therefore always generated, never typed or carried over from a named room.
- Raising the Argon2id cost was measured and not done. One derivation takes 289–303 ms in headless Chromium 159 on an Apple M2 Max and 1.25–1.28 s with the CPU throttled four times, a stand-in for a mid-range phone; two passes more would put a phone past two seconds before the first knock. More memory would need a new `libcrypto.wasm`. The words' 66 bits are the defence.

### Squats and handoffs

- **Day rollover and other keys.** `doorReplaced` names the key of the socket that took the door. Any key but the room's certified one is a squat at once: the holder stands aside, announces that it stopped, and the room rotates (below). A `doorOpen` met by another key is a squat, as before.
- **Replacements nobody asked for.** The only handoff is a `doorReplaced` under the certified key after this holder sent `door-pass` (within a minute). Any other replacement makes the holder look again after three seconds: if the certified key holds the door and no eligible holder in the room announced it, someone that kept the key took it, and that is a squat. A holder never retries such a door in a loop; with no announcement and no recent replacement it uses `replace` at most twice.
- **Lower ranks.** An arrival moves to the next rank only when a rank answers `absent` or cannot be reached (an instance's death); `busy`, the server's `doorBusy` and a knock that ends early are asked again at the same rank, from 1 s doubling to 15 s. Answers from two ranks within two minutes end the entry with `DoorSquatted`. A holder opens the door at each other top-three rank two seconds after it opens and then every three minutes (±20 %), and closes it there at once; a door held there under another key is a squat. Holding at two ranks was the alternative; probing was chosen because it keeps one socket per room.

### Rotation on departure

A member that leaves for good (a `remove` or `handoff` without `retain`) while the door is on knew its words, and perhaps its key. The certified chain marks the door stale from that change on (`doorStale`, derived, never carried): no grant through it is valid and holders close it. The coordinator turns it on again with new words and a new key at a new epoch when it is one of the door's eligible holders, and closes it otherwise, retrying with backoff until the room certifies one or the other. A member that finds the door squatted asks the coordinator to do the same (`door-request`). A pause does not rotate the door.

### Coordinators and R2

A member with `allowDirect: false` never becomes coordinator or a two-member standby while a member that allows direct links is online: a leaving coordinator names a direct member first, elections and standby grants skip it, and members do not vote for a handoff to it. If it coordinates anyway (no other choice, or as the founder), it admits nobody new, the door closes, and returns of paused seats still work. Its admissions resume when a member that allows direct links coordinates again.

### Who admits the arrival

**One admission, several carriers.** A door is only a carrier. It proves that both ends know a secret (the typed words and PIN, or a secret derived from a link), hands a typed-PIN arrival the room's invitation (room id, anchor, head, coordinator: what a link carries), and carries the signalling of one WebRTC link to the coordinator, the arrival's half sealed to the coordinator's one-time prekey. Everything that decides the admission then runs over that link, with the code a link join uses (`linkAdmission.ts`, `verifyAdmissionHead`): there is one implementation.

**What each check proves.**

- **The secret is what a newcomer trusts.** The words and PIN carry 66 bits and are shared by everyone who was given them; a link's secret carries 256 bits. The door session is keyed by that secret, and the holder's hello is signed with the door key inside the completed session, so a browser that knows the words but not the key cannot sit between an arrival and the room's door.
- **The chain proves descent.** Over its first link the newcomer receives the certified chain in pages and verifies it from the room's anchor: every member at the head was added, by majority vote, by members that descend the same way from the founding record. The coordinator at that head must be the authenticated other end of the link, with the same connection certificate (`DoorCoordinatorUnproven` otherwise). The chain travels over the link, so its size never meets the knock's budget: a room of four ML-DSA-65 members with forty changes behind it (over 1 MiB of chain) admits through the door like any other (`packages/rooms/tests/linkAdmission.test.ts`).
- **The door record at the head proves which door this is.** It must commit to the locator the arrival knocked at, under the key that signed the hello (`DoorSquatted` otherwise), at the epoch the coordinator's grant names, and it must not be stale (`DoorNotCurrent`).
- **Freshness proves the head is current.** A chain's old prefix stays validly signed after the room moved on, and a member removed since could show it. So members sign `[anchor, head, epoch, door epoch, door current, member, at]` with their certified identities when their head changes and every minute while the door is current, and send it to the coordinator, which hands the signatures to the arrival with the chain. The arrival counts a signature only from a member of the head its own verified chain reached, never from a list anyone supplies, and needs at least half of them, rounded up, each at most three minutes old with five minutes of clock difference allowed. Members never sign a head they left behind or one whose door is stale. Half rounded up, not a majority: one offline member of two, or two of five, closes no door. A coordinator offers a link at the door only once it holds that quorum.
- **A returning member** is checked against what it stored: the coordinator must be a member of its stored view, the pages must extend its stored head (its history request names that head; a history that forks from it has no such page, and a head that precedes it, or differs at the same height, is refused before a page is asked for), the anchor is its seat's, and it must hold a paused seat at the new head. Its grant names no door, and a stale door does not keep it out.

**Anyone who holds the current words can present a room at that door.** An arrival that typed words knows no anchor of its own: the holder's hello names one, and the chain is verified from it. Someone with the words and a door key of their own can therefore found a room whose door record commits to the same locator, and an arrival cannot tell it from the real one. That is why the words rotate on every permanent departure, and why a second holder at any rank is treated as a squat. A link arrival knows the room's anchor, so only the room's own chain passes.

**Before the chain is verified, an arrival reveals its connection description only to a coordinator it has reason to answer.** The answer and every candidate are sealed to a prekey that coordinator signed.

- **An arrival that typed words trusts the door's holder for this one step.** It knows nothing of the room, so nothing it holds could tell one coordinator from another. The holder, a member the room gave the door to, decides who receives the arrival's connection description: its hello, signed with the door key inside the completed session, names the coordinator (identity and connection certificate), the anchor and the head, and the arrival answers only an invitation that matches those signed values exactly. An honest holder signs only for the coordinator of its own certified view and passes on no other offer. The chain and freshness are then verified over the link before anything else is exchanged; a coordinator, head, door key or locator that the chain does not show aborts the admission and is reported as a squat (`DoorSquatted`). A holder that lies learns the arrival's address and nothing more (accepted: a forwarding holder can see a PIN arrival's address).
- **An arrival that already knows its coordinator answers no one else without proof.** A link names a coordinator, and a returning member stored one. When the room offers another, it must prove the successor inside the door session, before the arrival makes a description: the certified changes start at the head the arrival holds, with the coordinator it names there (the head its link names, whose state the proof carries and the head commits to, or the head a returning member stored), reach the offered head with none skipped, and certify the one that offers; and a recent quorum of that head's members signed that it is current, so a coordinator removed since cannot replay the changes that once elected it. The coordinator is followed through the verified view after every change, whatever kind of change moved it. A returning member then extends its stored chain with the proven changes and answers.
- **There is no unproven path.** Without a valid proof the arrival sends nothing and ends with `LinkTooOld`: "This link is too old for this room. Ask for a new link." The proof travels in pieces on the door session's short lane, and a knock (256 KiB each way) carries at most 160 KiB of it beside the offer, the candidates and the outcome.

**A head commits to the room's state (0.24.0-room.4, membership records version 6).** Until 0.24.0-room.3 a head was the digest of the change that made it, so the changes after a head could not be checked without all the changes before it, and a link arrival's proof had to start at the founding record. Now every proposed change records the SHA-512 digest of the room it makes: the members with their connection certificates in joining order, the coordinator, paused seats, whether seats are retained, the certified invitation, the door record with its entrants and whether it is stale, the identities and certificates that left for good, and the message policy. The head is the digest of the change and of that state. A member computes the state itself before it votes for a change and whenever it applies a certificate, and refuses one that records another, whoever signed it. A proof for a link arrival therefore starts at the head the link names: it carries the state there, which must hash to what that head commits to, and only the changes after it. [Encoding](wire-format.md#room-membership-records)

How many changes after a link was made its proof can carry, measured at the suites' real key and signature sizes (`scripts/measure-successor-proof.ts`, 5 December 2026). The smallest proof already holds the link's own invitation change, a handoff that keeps the old coordinator's seat, and that member's return; each further change is one more rotation of the invitation. The table counts the changes after the link's own, the handoff and the return included. Certificates carry the votes a coordinator certifies with (a majority), and the proof the freshness signatures of half the members, rounded up.

| Identities        | 2 members   | 4 members     | 8 members     | 16 members    |
| ----------------- | ----------- | ------------- | ------------- | ------------- |
| Ed25519           | 530 changes | 351           | 261           | 172           |
| ML-DSA-65         | 35          | 7             | 3             | none (209 KB) |
| SLH-DSA-SHA2-192s | 5           | none (216 KB) | none (359 KB) | none (645 KB) |

"None" gives the size of the smallest proof, which is over the 160 KiB a knock leaves for it. With every member voting on every change and signing freshness, the numbers are 530, 300, 189 and 107 for Ed25519; 36, 5, none (185 KB) and none (371 KB) for ML-DSA-65. Before this release an ML-DSA-65 room of four fitted three changes counted from its founding, and a room of eight none. A returning member's proof holds only the changes since it left.

What still does not fit is a room of sixteen ML-DSA-65 members and SLH-DSA rooms of four or more. Their arrivals by an old link end with `LinkTooOld` when the coordinator changed, and a fresh link works. Two ways to lift that, neither built: a larger holder-to-arrival budget at the server once the holder sent `doorAccept` (1 MiB and 96 frames would carry an ML-DSA-65 room of sixteen with about fourteen further changes, at 47 KB each); or a proof that holds the state at the link's head and freshness signatures of a majority of that head's members over the offered head and its coordinator, which does not grow with the room's history.

**A holder that forwards carries a channel it cannot read or steer.** The holder reads the arrival's request and the coordinator's offer, over which it signs its hello. The arrival then sends its capsule for the coordinator's prekey, once, and from there every message between the two is sealed, each way under its own key and counter, derived with HKDF-SHA-512 from the capsule's secret and bound to the knock, the anchor and both ends. The first sealed record each way is that end's digest of the offer: the coordinator ends the exchange if the arrival was shown another offer than it sent, and the arrival uses no description, candidate, end of candidates or outcome that the coordinator's key did not authenticate. A holder can drop a record, which ends the channel; it cannot read, alter, insert, reorder or replay one, so it cannot point an arrival's connectivity checks at an address of its choosing, and it no longer learns the outcome. The same lane code carries a room hop's control records and a door session's short records (`controlLane.ts`).

**Connections open as their candidates are found.** A description is sent at once and candidates follow it over the same path: sealed short records at a door, messages in an introduction, `candidate` records between members. The signaling server sees how many short records a knock carries, their sizes and their timing, never their content. Measured in Chromium 159 on an Apple M2 Max through p2party-server on loopback, Join pressed to this browser certified and connected (`tests/browser/roomAdmission.browser.mjs`, 5 December 2026):

| Arrival                                        | Before (0.24.0-room.2) | Now      | Of which the words' key derivation | Link open to certified |
| ---------------------------------------------- | ---------------------- | -------- | ---------------------------------- | ---------------------- |
| Desktop                                        | 8,792 ms               | 415 ms   | 318 ms                             | 15 ms                  |
| Page at a quarter of the processor             | not measured           | 1,615 ms | 1,378 ms                           | 40 ms                  |
| Arrival's address lookup answers after 5 s     | not measured           | 435 ms   | 333 ms                             | 16 ms                  |
| Coordinator's address lookup answers after 5 s | not measured           | 434 ms   | 336 ms                             | 15 ms                  |

The throttled page is a stand-in for a phone, not a phone, and loopback is not a mobile network: the cutover's gate remains an iPhone on mobile data. Before, the coordinator's offer waited for its browser to finish gathering (up to 8 s), so a slow lookup on its side delayed every arrival; the arrival's room also derived the door's keys from the words a second time, which `enterThroughDoor` now hands to it. What is left is one Argon2id derivation of 64 MiB and about 100 ms of handshakes.

Limits that stay:

- **Words authenticate a room only among people who keep them**, as above.
- **Freshness is as strong as the head's members are honest.** A party that alone forms half of a past head's members (a room of one or two, or removed members with enough accomplices), and kept that door's words and key, can still pass for that past room to someone who holds only those old words.

### Added, then seated (0.24.0-room.4)

A coordinator cannot know that a guest received its admission: the last message of any exchange can be lost. Until 0.24.0-room.3 an `add` made the guest a member at once, so a link that dropped between the coordinator's commit and the guest's install left a member that never learned it was one. In a room of two that seat blocked every vote (a majority of two is two), so the room could neither retire it nor admit anyone, and the guest's retry under a fresh identity always failed.

Now an `add` of a newcomer makes an **arriving** seat. It votes on nothing, counts toward no quorum and receives no messages, like a paused seat. Once the guest has installed its admission it signs the head that names it (purpose `take-seat`), and the coordinator certifies that proof as a `seat` change; only then is it a member. A seat nobody took blocks nothing: after the reload window (`seatWaitMs`, 15 minutes) the coordinator retires it by an ordinary certified `remove`, which needs neither the disconnect evidence nor the Leave vote that a member's removal needs, and its identity and certificate may never return. A seat that was taken keeps the owner's rule: an involuntary disconnect pauses it and its member returns to it.

A guest keeps one identity for every attempt of one entry (`JoinSeat`: the retries at a door, the retries of `joinByLink`, a person's "try again", a reload through `GroupReload`). The coordinator treats an answer from an identity that already holds a seat, taken or not, and is not online as that member returning knowing nothing: it sends the certified history with no grant, the guest verifies it from the anchor and must find its own seat at the head, and takes the seat if it was only added. A one-use link stays certified until its guest takes its seat (`invitationGuest`), so that guest can return by it too; it admits nobody else meanwhile. What remains: a one-use link's guest whose seat was certified and who never saw that commit cannot return by the spent link (a reusable link, the typed door and a member's invitation still bring it back).

Tested in Chromium against p2party-server (`tests/browser/roomSeats.browser.mjs`): the link cut at the guest's `add`, at its seat proof and at its `seat`, in rooms of two and three, through an introduction and through the typed door; each ends with one admission, one seat and messages in both directions, the door cases with no call from the page (one automatic retry, about 2 s). A third person joins a room of two past a seat nobody took, whose owner can still take it later; a seat nobody took is retired after its wait and its identity refused.

### The door of an invitation link

The owner's ruling: Create always makes the peer room, and a server-guided path is the automatic fallback for members into the same room. That path is the **link's door**.

- **Who holds it.** While a room's invitation link is live, its coordinator holds an ordinary protocol-8 door at the signal role of the operator that runs that link's introductions: the first of a link's two operators, the operator of a custom store, or that of the hosted stores, found in the signed directory by operator key. No switch, no question. It lets the door go with the link (revoked, replaced or spent) or with its seat. The typed words-and-PIN door stays separate, behind `door.open`, off by default.
- **Its keys.** The locator, the door session's secret and the door key all come from the link's 256-bit secret by HKDF-SHA-512 with the salt `p2party/link-door/v1` and their own infos ([wire format](wire-format.md#the-door-of-an-invitation-link)). No Argon2id: the secret is not guessable, so a slow phone does no 1.4 s derivation. The values have nothing in common with what the link's introduction derives from the same secret, so the operator cannot link a door to an introduction by its values.
- **Anyone with the link can hold it.** That is a denial of the door and nothing more: the arrival answers only the coordinator the link names, or a successor the room proves from the link's head (the state at that head, the changes after it and the members' freshness signatures), and it verifies the chain from the link's anchor. The existing squat rules apply: a holder that presents another record than the one both ends derive, or that took the door without the coordinator's knowledge, is a squat (`DoorSquatted` for the arrival, `link-squatted` for the coordinator, whose guests still come in by the introduction; a new link brings the fallback back).
- **The admission check** is `verifyAdmissionHead` with one more case: no head records the door, so the head must certify the link's ticket at the link's parent (`LinkTooOld` otherwise), the grant names no door, and half the head's members, rounded up, must have signed that the head is current. Members sign that freshness while an invitation link is live, not only while a typed door is current.
- **The entry.** `joinByLink` starts the private introduction, and after `privateMs` (6 s; at once if the introduction failed, and on every later attempt) knocks at the link's door as well, as the same identity. The door drops an introduction that the coordinator has not answered (`abandonInvite`) and steps back while one is being certified, so the two ways end in one admission and one seat. It reports the way that admitted (`path`) and every step.
- **R1.** A guest that tried the introduction has contacted the link's operator, which also holds the door (`enteredThrough`); every member that knows the link keeps that operator out of its lookup servers, as for any door.

Measured in Chromium 159 on an Apple M2 Max through p2party-server on loopback (`tests/browser/roomLinkDoor.browser.mjs`, 5 December 2026), with the link's stores unreachable, Join to this browser certified and connected through the link's door:

| Arrival                                   | Introduction gave up | Door session up | Link open | Certified |
| ----------------------------------------- | -------------------- | --------------- | --------- | --------- |
| Desktop                                   | 1,513 ms             | 1,565 ms        | 1,603 ms  | 1,618 ms  |
| Page at a quarter of the processor        | 1,518 ms             | 1,618 ms        | 1,694 ms  | 1,731 ms  |
| Stores that never answer (door after 6 s) | 6,001 ms             | 6,048 ms        | 6,085 ms  | 6,100 ms  |

The door itself takes about 100 ms once it is tried. The 6 s head start is a parameter: on the owner's iPhone the private introduction took 11 to 14 s when it worked, so on that network a shorter head start would let the door admit most arrivals; the price is that the door's operator sees one more knock. Stores that refuse at once and stores that never answer run on this machine, in browsers (`tests/browser/roomLinkDoor.browser.mjs`) and with fakes (`packages/rooms/tests/linkDoorAdmission.test.ts`). What these tests cannot show: a real mobile network, stores that are slow rather than unreachable at the packet level (the Linux network lab), and the race of both ways completing at once in browsers (unit-tested in `packages/rooms/tests/linkDoorAdmission.test.ts`; the one seat it rests on is tested in browsers above).

**The private introduction, timed (0.24.0-room.8).** The head start only keeps the door's operator out if the introduction finishes inside it. Measured with the site's build (p2party.com `55326b0`, its SDK modules replaced and given timing marks) in Chromium at 390 by 700 on loopback against p2party-server `b5b09e8`, one new room per run, Join to the room's composer on the guest's page (the research report `2026-12-06-join-timing`, whose tools measured 0.24.0-room.8 too):

| Release       | Runs | Join to composer, mean | Door contacted | Waiting for "joined" | Room invite | Guest's answer |
| ------------- | ---- | ---------------------- | -------------- | -------------------- | ----------- | -------------- |
| 0.24.0-room.7 | 6    | 6,971 ms               | 5 of 6         | 3,002 ms             | 140 ms      | 129 ms         |
| 0.24.0-room.8 | 5    | 3,691 ms               | 0 of 5         | 4 ms                 | 13 ms       | 4 ms           |

Four changes made the difference. The coordinator tells the guest "joined" as soon as the room certified it, before its own work after an admission. That work is the standby of a room of two, which it now prepares once the guest's consent to direct links is stored: it used to try before, find none, and wait out the 15 s limit, so the guest waited 3 s for the word and a second guest within those 15 s went to the door. The free introduction's admission work (19 bits of SHA-512) runs in a worker, while the introduction module loads: Chromium resolves a WebCrypto digest without giving the page a turn, so it was one long task of 0.2 to 1.7 s on an Apple M2 Max and up to 5.1 s at a quarter of its processor. With `useStun: "auto"`, as the site sets it, each side looks at its own candidates while the browsers meet, the member when it found the opening and the guest when it claimed it, and the room's link takes that look if it is younger than 30 s (`SCOUT_FRESH_MS`: longer than the 11 to 14 s an introduction took on the owner's iPhone, short enough that a phone that changed networks since looks again). The admission work still takes 0.1 to 1.7 s of the remaining time, off the page now. Tested in `tests/browser/roomLinkPrivate.browser.mjs`: the guest opens no socket to the door, the standby is ready at once, a second guest is admitted by the introduction, and after its introduction each side makes one connection, the room's link.

### The relay of a door's operator (0.24.0-room.4)

A guest whose network lets nothing through directly can still enter through a door, words-and-PIN or link, over a relay of the operator that runs that door.

- **Who may use it.** Only the link negotiated through a door: its guest reached that operator to knock, and the coordinator reached it to hold the door, so neither shows the operator an address it did not already have. That one link takes relay candidates at both ends (`allowRelay`). A coordinator that answers a door session another member holds and forwards takes none: it never reached that operator. A member that entered privately never asks for a grant and never takes a relay candidate; its own invitation code is refused if it carries one. Links between members stay direct, and a member that cannot reach the relayed guest directly reaches it through the coordinator, as before.
- **When.** An attempt through the door is direct. An attempt whose door session opened and still failed makes the next attempt ask the operator for a grant over the knock's socket, which the holder has accepted (`OperatorRelay`, `packages/rooms/src/operatorRelay.ts`). The grant's TURN server is added to that link only. An operator that refuses, or runs no relay, leaves the attempt direct.
- **For how long.** The room keeps the grant, and the door socket it was issued over, only while the link's selected path runs through the relay: it checks every 5 s and returns the grant and closes the socket as soon as the browser reports a direct path, when the link ends, or when the room closes. `state.operatorRelay` names the operator while the link runs over its relay: a page can say so.
- A separate TURN connection can carry an authenticated ICE exchange for a new direct room link. If direct delivery is still unavailable, an eligible room link may carry encrypted data over TURN. Its dedicated control stream negotiates ICE restarts and the grant is returned when a verified direct pair takes over. A grant expires under the operator’s normal policy. Renewal remains open. [Peer-assisted recovery](../packages/rooms/README.md#recover-a-room-when-a-phone-changes-networks)
- **What the server allows (p2party-server, the door release).** Door grants are counted per source: four an hour per IPv4 address or IPv6 /64, eight per /24 or /48. A holder may draw one only while it has an accepted knock open; an admitted arrival only while its door socket stays open. Every grant is revoked when the socket it was issued over closes. The arrival asks right after its own key confirmation, which can come before the holder's acceptance reaches the server; the server then answers `invalid_account`, and the arrival asks again after 0.2, 0.4, 0.8 and 1.6 s (0.24.0-room.5). Any other refusal, `relay_busy` included, is a normal outcome: the attempt stays direct and the arrival's steps say so (`direct`).

Measured in Chromium 159 on an Apple M2 Max (`tests/browser/roomRelay.browser.mjs`, 5 December 2026): p2party-server with the signal and relay roles (its grant issuer without the coturn child, a test hook), a stock coturn 4.19.2 on loopback, and a guest page that gathers relay candidates only. The guest's first, direct attempt fails after about 20 s; the second asks for a grant and is certified over the relay at 23.0 s, one retry. A text and a 64 KiB file pass both ways over it. When the coordinator leaves, the guest returns the grant and closes the socket. A guest that connects directly asks for nothing and closes its socket at once; a member that joined privately has no TURN server on any connection and exchanges texts with the relayed guest through the coordinator. Two things here are not production: the stock coturn checks HMAC-SHA1 credentials, so the test adds each issued grant to its user database, and a relay on loopback cannot send to a browser's LAN address, so the coordinator's page gets a loopback address on the same server as a stand-in for its routable one. The 20 s the first attempt takes to fail is most of the wait; a guest whose browser gathered no candidate at all could ask for the relay at once.

### R1, for every member and every link

- Every ICE configuration goes through the room's R1 filter: links, coordinator recovery, member returns, the coordinator's listener and every introduction (`DynamicGroup.filterLookup`).
- Only an origin the signed directory lists can be excluded. Its hosts are taken from the directory when it is first verified and kept in the room's checkpoint, so an operator that served the door and later left the directory stays filtered, across reloads. An origin named before the directory is here (in an invitation or an announcement) waits, and no lookup server is used meanwhile; the directory then admits or drops it, and an unlisted one changes nothing. A saved set is read strictly: an entry that is not an HTTPS origin with its hosts, or a list shorter than the count saved with it, makes it incomplete, and then no lookup server is used until the directory is here and every signal operator it lists is kept out.
- A room whose door is on uses no lookup server until the signed directory loads. `door-held` counts only at an origin the directory lists.
- The coordinator passes every verified `door-held` of the current epoch to each member whose link opens, and the holder and the coordinator tell a newcomer again once its seat is certified; an announcement that reached it while it was still arriving is kept and read then (0.24.0-room.5). So a member admitted later keeps the door's operator out too. Invitations name the origins that served the door, so a newcomer keeps them out from its first link, before it holds the chain.
- Every member that knows the room's invitation link keeps the origin the invitation names for its introductions (its first operator, its first custom store, or the hosted stores) out of its lookup servers, from the invitation alone, whether or not it was opened with `door` (0.24.0-room.5).
- An operator is one key in the signed directory: once it is verified, every origin listed under that key served the door, and a browser that reached any of them for this room has contacted the operator (0.24.0-room.6, D26). The coordinator serving the room's link at the operator's stores and a guest whose introduction ran there have contacted it, as has a guest the link's door admitted; they keep its lookup servers. A member that came in through a member, or back through the members, has not, and keeps them out. Tested with both shapes of directory, one origin for every role and one origin for each (`roomLookup.browser.mjs`, `doorAnnouncements.test.ts`).
- A browser that contacted an operator for this room (a guest that knocked at the door or came in by the link's door, a holder or a coordinator that holds a door) may add that operator's own lookup servers to its links, and only those the application's `confirmContactedLookup(entries)` returns for the signed directory entries of the operators it contacted (`DoorOperators.contactedEntries`). `consentedLookupUrls` gives the one the person agreed to (`introductionLookupConsent`, the consent a link's lookup after an introduction uses): the operator by name, by key when the consent names one, and the URL agreed to, at most one. Without the option nothing is added; with `useStun: false` it is never asked; the R1 filter still applies. A link reads the room's lookup servers each time it builds a connection, so a guest's first link, made before the signed directory loads, has them once it turns to a lookup; the directory starts loading when the guest's room is made and when a holder reports its door. That STUN server sees the browser's public address, which may differ from the address the browser's signaling or HTTPS connection to the operator came from (through a proxy, or a VPN that carries only some traffic). Until 0.24.1 no room link of a guest by words or by the link's door named any ICE server, and a phone on a mobile network could not reach a computer behind NAT (`roomStartup.test.ts`, `roomLookup.test.ts`).
- A link that may not use a relay checks its selected pair when it is up and from time to time after. Either of two rules closes the link, and the room links again or, failing that, the member reaches the others through the coordinator's forwarding: a relayed candidate at either end; or a remote address the browser shows that is an operator's relay address this browser knows (from a grant it was given, the relay role's `addresses` in the signed directory, or an address its relay URLs give literally), whatever type the peer claimed for it. Addresses compare in one form (`canonicalIp`); a relay named by a host name gives no address, since a browser cannot resolve names. A peer-reflexive remote is accepted: Chromium shows no address for one, and a member on the same network (whose browser names its addresses by mDNS name, as Chromium does by default) or behind a carrier's endpoint-dependent NAT reaches the other end just so. Until 0.24.0-room.7 such a remote closed the link, which closed every link on one network (`tests/browser/roomMdns.browser.mjs`, now pass/fail for both mDNS shapes) and would have closed mobile links.

**What R1 holds, and its limit.** A member that came in privately never asks the door's operator for a relay or a lookup, never selects a path through a relay of its own, and never selects a path to an address an operator publishes as a relay address (`roles.relay.addresses`: one to four distinct IPs, IPv4 in dotted decimal, IPv6 in lower-case RFC 5952 form, no brackets, zone or IPv4-mapped form; `relayAddresses` in `directory.ts` is the one validator). A malicious member it links to directly learns its address anyway, and could route its own end through an operator's relay to show that address to the operator: the browser cannot see it, since the relay then appears as a peer-reflexive remote with no address. The later backstop is server-side: per-grant peer scoping in coturn (a patch, not yet built).

- A member that knows the door's words also keeps out the operators of the three instances that rank first for its locator, since a holder probes them.
- Applications pass `door.instances` to every room, including rooms entered by link: without the signed directory a member that must keep an operator out uses no lookup server at all.

### Limits

An in-band door session carries at most 64 records and 1 MiB each way and buffers eight. The coordinator runs one door admission at a time, from a queue of two per door that the doors take in turn (the typed door it holds, each member that forwards for it, the link's door), so a door kept busy turns no other door's guests away (`admissionLanes.ts`, 0.24.0-room.5). It waits 20 s for a sealed answer and runs one forwarded admission per holder at a time. An admission offered a link that ends before the room accepted its answer (`DoorUnanswered`), or times out, turns the forwarding holder away for a minute, however it ended.

### Files

A recipient keys an incoming file by its author and file id, so no member can take another's file over by reusing its id; receipts go to the true author. A manifest above 64 GiB is refused before anything is allocated. A recipient takes a chunk only within two windows (16 chunks) of the first chunk it lacks, and a sender never sends further ahead, so one chunk can no longer make a browser reserve space up to the file's end (0.24.0-room.5). An incomplete received file not written to for 24 hours is deleted at start, and a resumed file is cut back to the chunks its saved record holds. With OPFS, received files live in one directory per room and identity. The receiver records completion only after `onFile` succeeds, then removes the transfer's stored copy. Without OPFS, IndexedDB commits each verified chunk and its inventory together. OPFS keeps one writable per file, committed at half the written size (8 MiB at least): 56.6 MiB took 0.39 s instead of 39.9 s in Chromium.

## Offline texts and room invitations

The [optional text board](room-api.md#offline-text-delivery) extends the live room's outbox. The room still certifies membership. A member can go offline and retain a seat, including one the room has paused. A member who leaves gives up the seat. A fresh arrival cannot read earlier texts by scanning the invitation or entering the words.

### What the board carries

While connected, a recipient gives one author a random 32-byte secret in a signed `group-text-key` offer inside the live hybrid envelope. The room wraps these directional secrets in the local reload vault. Each copy has a random 12-byte IV. The two endpoints derive a 32-byte one-use deletion proof with HKDF-SHA-512 from that directional secret, the IV, the room anchor, author, recipient and signed text ID under a dedicated label. Its SHA-256 digest is the public 32-byte salt. HKDF-SHA-512 binds the AES-256-GCM key to the room anchor and the ordered pair. Anyone who obtains a directional secret may be able to read past copies for that direction.

The public bytes are the salt, IV and authenticated ciphertext. Inside are the original signed text, its expiry and, when space permits, up to 32 membership certificates that the recipient may have missed. The recipient checks them against its own certified history. A longer gap can require live synchronization. A board response cannot change the room's membership or advance a member's votes.

- `POST /service/text/v1` accepts one unpadded `application/octet-stream` body of 29 to 524,288 bytes. A successful store returns 204. Retries and replicas of one recipient's copy carry the same bytes.
- `GET /service/text/v1/<after>` takes a public decimal cursor starting at zero. A 200 response contains up to 32 rows totaling at most 1 MiB, including framing. Each row has an increasing positive signed 64-bit cursor, an unsigned 32-bit length and that many bytes. Both integers are big-endian. Continue from the last cursor until a page is empty. Readers can save progress separately for each board.
- The client omits credentials and referrers and refuses redirects. All readers see the same public sequence. No public field names a room, author or recipient. A deletion request can link the requesting IP to one copy. Operators can still infer relationships from addresses, sizes, matching copies, read positions and timing. There is no cover traffic. A public copy can be retained by third parties past its 24-hour validity.
- After verifying and accepting the text, the recipient posts the proof to `/service/text/v1/ack` on both hosts. The sender can do the same after a verified live receipt. A matching digest removes the encrypted body and releases capacity. A duplicate is harmless. A missing replica or interrupted request can be retried while the room and vault are available. The host retains a compact mark until expiry to stop a retry from republishing the text.
- Connected volunteers receive `group-text-clear` proofs. Returning volunteers can scan `GET /service/text/v1/cleared/<after>` to remove matching copies. Each entry contains an eight-byte big-endian cursor and the 32-byte digest. The public sequence reveals which stored copies were cleared and in what order. The sender still needs a live receipt to report delivery.

### How the site uses the SDK

The hosted room flow on p2party.com enables offline texts by default with two configured stores when the browser can retain the vault and the user allows contact with those stores. The SDK itself contacts no board unless the application supplies one. The site's manual exchange, volunteer introduction and custom operator paths do not select the hosted boards.

- To come back after closing the tab, enable **Remember rooms on this device** before entering. The browser can then save an encrypted single-use return claim for up to 24 hours. Open `/r/` in the same browser profile and choose **Resume room**. Anyone using that profile can resume. An abrupt shutdown can prevent saving. **Leave room** removes the return key. The ordinary same-tab reload window is 15 minutes, extended to 24 hours for offline texts.
- Local alerts work while the page is running. Optional Web Push requests a generic notification and can expose the subscription endpoint, requester IP and timing to the alert service. Opening an alert still requires the saved seat to read earlier texts.
- The site shortens the invitation carried by its QR code in the URL fragment. It packs repeated and encoded fields locally and expands them back to the original SDK bytes before verification. Older uncompressed links still work. Long hand-carried codes and replies play as a sequence of smaller QR frames, normally up to 100 payload characters each. The frame checksum helps assemble the sequence. The room still verifies the complete invitation or reply.
