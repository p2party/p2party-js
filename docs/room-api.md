# Peer-hosted rooms: `@p2party/rooms`

`@p2party/rooms` is the room that its members keep. It holds a certified rolling member list, seats that pause on an observed disconnect, per-recipient envelopes, recovery through members and a send window. Doors into a room are carriers: an invitation link, an introduction through hosted or operator stores, a volunteer, or a manual exchange of codes.

The module runs in browsers. It uses `RTCPeerConnection`, `localStorage`, `sessionStorage` and IndexedDB, and it imports nothing from React or from a ledger.

## Configure once

The application supplies what belongs to it. Call `configureRoom` once at startup, before a transport, invitation or introduction is used. The module reads each value when it needs it, so import order does not matter. Later calls merge into the earlier configuration.

```ts
import { configureRoom } from "@p2party/rooms";

configureRoom({
  // The libcrypto.wasm bytes, integrity-checked by the application.
  loadWasmBinary: () => loadSelfHostedWasm(),
  // The native ML-DSA-65 and SLH-DSA-SHA2-192s signer.
  contactSignatureProvider: () => import("./nativeSigner"),
  // The algorithms this release accepts. Defaults to every SDK suite.
  cryptoPolicy: {
    identity: ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s"],
    keyAgreement: ["X25519"],
    pinAuthentication: ["CPace"],
    hybridSuites: ["hybrid-mlkem512", "hybrid-mlkem768", "hybrid-mlkem1024"],
  },
  // The signing algorithm of a fresh member identity. Defaults to the first
  // enabled algorithm.
  signingPreference: async () => "Ed25519",
  // The origin every invitation link names. Defaults to https://p2party.com.
  publicOrigin: "https://p2party.com",
  // The hosted introduction service's published terms.
  pilot,
  // The pinned blind-discovery module, its WASM and its profiles.
  blindRendezvous: {
    profiles,
    load: async () => {
      const [module, wasm] = await Promise.all([
        import("./blind-rendezvous/trial.mjs"),
        fetch(wasmPath, { integrity }).then((r) => r.arrayBuffer()),
      ]);
      return { module, wasm };
    },
  },
});
```

| Value                      | Needed by                                     | Without it                  |
| -------------------------- | --------------------------------------------- | --------------------------- |
| `loadWasmBinary`           | room and volunteer transports                 | they throw                  |
| `contactSignatureProvider` | post-quantum member identities, envelope keys | they throw                  |
| `cryptoPolicy`             | every transport and identity                  | every SDK suite is enabled  |
| `signingPreference`        | a fresh member identity                       | the first enabled algorithm |
| `publicOrigin`             | invitation links and the pasted-link check    | `https://p2party.com`       |
| `pilot`                    | hosted introductions, address lookup defaults | they throw                  |
| `blindRendezvous`          | store introductions and blind chat            | they throw                  |

The signer uses the SDK's `ContactSignatureProvider` interface and its suite registry, `contactSuites`. The SDK has no native ML-DSA or SLH-DSA of its own, so the application provides one.

## What it exports

- **The room:** `createDynamicGroup(options)` returns a `DynamicGroup` that sends texts and files, admits members, elects a new coordinator and reports `DynamicGroupState`. `GroupReload` keeps a room's identity and records across a reload; the page keeps its snapshot ([Across a reload](../packages/rooms/README.md#across-a-reload)).
- **Invitations:** `rollingInviteLink`, `readRollingInvite`, `rollingReplyText` and `readRollingReply` for the link door; `peerInviteFragment(text, path?)` and `privateGroupInviteFragment(text, path?)` route a pasted link, opened on the origin's root (the form a room signs) or on `path`, the page the application opens rooms on (an absolute path on the room's origin, for example `"/r/"`; anything else throws `TypeError`). A room link begins `p2party-group-blind-v5.` (`BLIND_GROUP_INVITE_PREFIX`), an invitation carried by hand `p2party-private-group-v6.`.
- **Retired rooms:** `isRetiredRoomLink(text)` is true for a link, fragment or code of a room this release no longer opens: peer-hosted rooms before version 6 (`p2party-private-group-v1.` to `v5.`), room links before this release (`p2party-group-blind-v1.` to `v4.`), and the words-and-PIN rooms' links (`#v5.…`, `#local.…`, `#name=…`, `#name-v3=…`, which count only as a link or fragment, never as bare text), on any page of the room's origin. Nothing is decoded or contacted. `RETIRED_HANDOFF_KEYS` names the reload handoffs earlier releases left in a tab (`p2party.groupReload.v1` to `v3`, `p2party.roomReload.v1`), and `GROUP_HANDOFF_KEY` (`p2party.groupReload.v4`) the one p2party.com keeps its snapshots under; `purge()` removes all of them.
- **Introductions:** `joinByLink` joins by an invitation link, with the link's door as its automatic fallback; `newGroupEntry`, `protectGroupEntry`, `groupEntryLink`, `readGroupEntry`, `listenForGuest` and `enterGroup` introduce a member through stores; `bookOperators` and `operatorAccess` through two chosen operators; `createVolunteerRelay` and `createVolunteerEndpoint` through a volunteer.
- **Address lookup:** `selectRoomLookup`, `verifyLookupDirectory`, `signRoomLookup` and `verifyRoomLookup` choose and certify which STUN servers a room may use.
- **Defaults:** `DEFAULT_SIGNALING_URL`, `DEFAULT_STUN_URLS` and `iceConfig(urls)`, the one home of the servers a browser uses until told otherwise. The module is small and imports nothing else.
- **Diagnostics:** `connectionAttempt`, `subscribeTimeline` and `timelineReport` record a copyable connection report that names no peer.

- **Envelopes and door keys:** `createGroupEnvelopes`, `GROUP_ENVELOPE_SUITE` and `GroupEnvelopeUnknownKey` ([End-to-end group envelopes](#end-to-end-group-envelopes)); `deriveOneRoomDoor`, `createOneRoomDoor`, `oneRoomLocator` and `oneRoomLocatorCommitment` ([The words-and-PIN door](#the-words-and-pin-door)). A room loads its envelopes by itself; `createDynamicGroup({ envelopes })` replaces them, for tests only.

The membership, delivery, liveness and envelope records (`rollingGroup*`, `groupEnvelope*`, `dynamicGroup*`) are exported for tests and tools.

## Bundling

Each source module is its own file under the package's `lib/`, and the package marks them free of side effects. A bundler can therefore split the room the way it splits the application's code. For example, a page that only parses an invitation does not load the transport. The room imports the packages under it (`@p2party/session`, `@p2party/net`, `@p2party/protocol` and `@p2party/crypto`) by name and never bundles them, so a page holds one copy of each and one WASM loader. npm installs the exact dependencies declared by `@p2party/rooms` ([Install](../README.md#install)). [Source layers](layers.md)

## Join by link

`joinByLink` is the one entry for a person who opened an invitation link. It needs nothing typed and asks nothing: the private introduction through the link's stores runs first, and the door of the same link at the operator of those stores is tried as well after a head start, or at once when the introduction fails. Whichever admits first wins; the other stops. [Design](one-room.md#the-door-of-an-invitation-link)

```ts
import { createDynamicGroup, joinByLink, readGroupEntry } from "@p2party/rooms";

const entry = readGroupEntry(location.hash);
const joined = await joinByLink({
  entry,
  // Every attempt is the same identity: pass it on as `restored`.
  room: (restored) =>
    createDynamicGroup({ groupId: entry.groupId, restored, door, onState }),
  seat: vault, // a GroupReload keeps the identity across a reload; optional
  instances: signalEntries, // the signed directory's signal entries
  lookup,
  signal,
  onStep, // (step, report?): "introducing", then "finding", "checking", "confirming", "waiting", "retrying", "direct"
});
// joined.group, joined.path: "introduction" | "link-door", joined.origin
```

- **Steps.** `introducing` carries the introduction's own report (`{ code }`, `{ problem }` or `{ problem: "full", retryAt }`); the door's steps follow if it is tried; `retrying` is also a whole attempt that failed and is tried again (1 s doubling to 15 s, for `patienceMs`, ten minutes), with the failure's `problem`; `direct` says the door's operator refused that attempt a relay (`relay_busy` among others), so it runs without one (`no-relay-free`, or `no-relay` when none was offered). Every report is codes; the page words them. `privateMs` is the introduction's head start (`LINK_PRIVATE_MS`, 6 s).
- **Timing.** The coordinator tells a guest "joined" as soon as the room certified it, and only then prepares a room of two's standby, which it now does once the guest's consent to direct links is in (since 0.24.0-room.8; before, the guest waited for that work, and the standby was never prepared, so the coordinator waited out its 15 s limit and served no other guest meanwhile). A guest's admission work for a free introduction runs in a worker (on the page, with a turn for its event loop every 8 ms, where no worker can run), and the introduction module loads meanwhile. With `useStun: "auto"`, each side looks at its own candidates while the two browsers meet (the room's `scout()`, called as an introduction begins), and the room's link made after takes what it saw if it is younger than 30 s (`SCOUT_FRESH_MS`). Measured on loopback, Join to the room's composer on the site: 3.7 s, the door not contacted in 5 of 5 joins (7.0 s, and contacted in 5 of 6, before). [Measurements](one-room.md#the-door-of-an-invitation-link)
- **One seat.** Both ways and every retry use the identity `seat` holds (`memorySeat()` when none is given), so the room can add this browser once at most. The door drops an introduction the room has not answered (`room.abandonInvite()`) and leaves one the room is already certifying to finish.
- **Failures.** A rejected entry carries a `problem` code as below. `link-too-old`: the room no longer certifies this link, or its coordinator changed and cannot be proven from the link's head. `door-absent` after the patience: no member holds the link's door (the link was revoked, or nobody is online). `door-squatted`: a holder presented another record than the link's.
- **The coordinator's side** needs nothing new: a room given `door` (at least `instances`) holds the door of its live invitation link while it coordinates, and lets it go with the link or the coordinator's seat. `state.linkDoor: { holding }` shows it; `onNotice("link-squatted")` says that someone else with the link holds that door (the introduction still works; a new link brings the fallback back).

## Retry and return

A room cannot know that a guest received its admission. A guest therefore keeps one identity for every attempt of one entry, and a room gives a returning identity the seat it already has.

- `createDynamicGroup({ restored: { identity, certificate } })`, with no `state`, is that identity knowing nothing of the room. `JoinSeat` gives a fresh copy for each attempt (a room wipes its own when it closes): `memorySeat()` for the life of the page, or a `GroupReload` (`vault.own()`), which keeps it across a reload; keep the join with `vault.snapshot({ joining: { version: ROLLING_VERSION, link, until }, … })` where a reload finds it, and reopen it with `GroupReload.restore(readVaultClaim(kept, lifetime), lifetime)`.
- `enterThroughDoor` and `joinByLink` retry by themselves with that identity (`seatFor` and `seat`). For a "Try again" button after a final failure, call them again with the same seat.
- A newcomer is added, then seated: `state.members` lists it only once it has proven it learned of its admission, which the room does by itself. A seat nobody took is retired after `seatWaitMs` (15 minutes); that identity cannot join again, and a fresh one must.

## Offline text delivery

The source version supports pickup after the sender disconnects. Both members need a vault and a compatible room connection first. Each recipient sends the author a signed pickup key inside a live encrypted envelope. `state.offlinePeers` lists peers whose keys this browser has received. A fresh invitation gives a newcomer no access to earlier texts.

Choose the board origins in the application and check consent before contacting them. Use the same options on the founder, guest and return paths. For example, an application that already has the room's `vault` can add these options to `createDynamicGroup`.

```ts
import { createTextBoard, type GroupReload } from "@p2party/rooms";

function offlineOptions(vault: GroupReload, first: string, second: string) {
  return {
    storage: async () => vault,
    textBoard: [createTextBoard(first), createTextBoard(second)] as const,
  };
}
```

For a new seat, create the vault in `storage(identity, certificate)` with `GroupReload.create(identity, certificate, lifetime)` and keep its handle. A single `TextBoard` also works. Without a vault or a board, queued texts wait for live delivery. Files and calls never go to the board.

### Sending and returning

1. When `state.canQueueText` is true, call `await room.send(text, showQueued)`. The callback receives the ID once the text enters the outbox for its original audience, including paused seats. `canSend` requires a reachable peer. Using `send(text)` without the callback waits for receipts from the peers reachable at send time.
2. Reachable members receive the text over the live room. For each unreachable recipient with a pickup key, the author posts a separate encrypted copy. In `pendingTexts`, `waiting` lists outstanding recipients and `stored` lists those with unexpired copies accepted by **all** configured boards. Keep the sender open until storage succeeds. Queueing alone gives no assurance that any server has the text.
3. To go offline, take the latest `state = room.checkpoint()` and save `vault.snapshot({ state })` locally before `room.close()` and `vault.close(true)`. Both checkpoint and snapshot can be unavailable. Keep only a current, valid handoff and protect it as a credential. The application controls the vault lifetime and calls `vault.renew()` while active.
4. On return, validate the saved claim with `readVaultClaim` and consume it once with `GroupReload.restore(claim, lifetime)`. Use its returned `identity` and `certificate` together with the saved `state` as `restored`, and return its `vault` from `storage`. An optional third argument to `restore` sets the lifetime of the next claim. Discard spent copies. If the member explicitly leaves, use `room.leave()` and discard the handoff and vault when giving up the seat.
5. While a member is unreachable, readers scan public pages and try their keys locally. The room verifies expiry, the certified audience and the author's signature before delivering through `onMessage`. The usual replay checks cover both live and stored copies. Only a live receipt confirms delivery to the sender. A member leaving before confirmation can put the text's ID in `unconfirmedTexts`.
6. Once `onMessage` succeeds and the room records the text ID, it queues a one-use proof for each board's `ack` method. The author can also submit a proof after a verified live receipt. A board can link the caller’s IP to that copy. Explain this before users opt into a hosted board. Implement the optional `cleared` stream to let volunteers follow removals.

Each pickup removes only that recipient's copy from reachable boards. Undelivered copies expire after 24 hours. An expired vault, a missing key, a full store or a long gap in membership history can prevent pickup. A live connection may still deliver a queued text. [The room design note](one-room.md#offline-texts-and-room-invitations) describes the wire format and the site's return policy.

### Volunteer copies and alerts

With `volunteerTexts: true`, a member can keep up to 512 encrypted copies or 8 MiB per room, whichever comes first, and offer them to returning direct peers. Holding copies gives the volunteer no extra decryption keys.

For optional notifications, supply `textAlerts.ticket()` and `textAlerts.notify(ticket)`. The first resolves to an opaque, short-lived base64url ticket or `undefined`. The room sends the ticket inside a signed, encrypted key offer. The second can request a generic alert when at least one board has accepted a copy for an unreachable peer. Keep the service URL under application control. Ask for consent before sending or subscribing because the alert service can associate a requester's IP and timing with a destination subscription. An alert can be missed or spurious. The room still has to retrieve and verify the text.

## The words-and-PIN door

A room may have a door that people enter by typing its two words and four PIN words. It is off by default. One member holds it at a signaling server that speaks protocol 8; the server keeps that member's socket and relays the PIN session between it and an arrival. It never sees the member list. [Design and wire](one-room.md)

```ts
import { createDynamicGroup, enterThroughDoor } from "@p2party/rooms";

// The signal-role entries of the signed directory (loadDirectory). Load them
// without contacting the operators, for example from the application's own
// origin: a member that never entered through an operator must not reach it.
const door = { instances: async () => signalEntries };

// Create with the door on, or turn it on later with room.setDoor(true).
// Its words are always generated.
const room = await createDynamicGroup({
  groupId,
  founder: true,
  door: { ...door, open: true },
  onState,
});
// state.door: { state, epoch, name, words, holding, key?, holder?, pending? }

// Someone types the words and the PIN.
const entry = await enterThroughDoor({
  name,
  pin,
  instances: signalEntries,
  // Show the one-line disclosure first: holding the door lets the
  // signaling operator see this browser online.
  // Pass the derived keys on: the room does not derive them again. Every
  // attempt is the same identity (`restored`), so a retry returns to a seat
  // the room already gave it.
  group: (invite, origin, keys, restored) =>
    createDynamicGroup({
      groupId: invite.groupId,
      restored,
      door: {
        ...door,
        entered: { origin, name, words: pin, keys, holdDoor: true },
      },
      onState,
    }),
  signal,
  onStep, // (step, report?): "finding", "checking", "confirming", "waiting", "retrying"
});
```

Pass `door` (at least `instances`) to every room, also one entered by link: a member that must keep the door's operator out of ICE (R1) uses no lookup server until the signed directory names that operator's hosts.

- **Keys.** `deriveOneRoomDoor(name, pin, { wasmBinary })` gives the PIN key, the locator and its commitment; `createOneRoomDoor({ wasmBinary })` generates fresh words (66 bits). The locator depends on the PIN, so a wrong PIN finds no door (`DoorAbsent`); a right locator with a wrong PIN key ends as `DoorPinRefused`. The locator is an offline verifier for the words to any operator that sees it. [What the locator gives away](one-room.md#what-the-locator-gives-away)
- **Instances.** `pickForRoom(entries, "signal", locator)` ranks instances by SHA-512 rendezvous hashing, highest score first. The holder opens at the first rank and moves to the next when one fails. An arrival knocks at the top three; it moves on only when a rank says nobody holds the door there or cannot be reached, asks a busy rank again with backoff, and keeps trying every 30 s for ten minutes. Answers from two ranks end the entry with `DoorSquatted`.
- **Admission.** The door is a carrier: the arrival asks, and the holder's hello, signed with the door key, comes with the coordinator's offer of one link and its one-time admission prekey, and names that coordinator and its head. The arrival checks the hello against its locator's commitment and against the offer, and seals its answer and its candidates to the prekey. A holder that is not the coordinator forwards the exchange in-band (`door-admit`, `door-reply`) and cannot read them. The admission itself runs over that link, exactly as for an invitation link: the certified chain from the anchor, the coordinator, the door record at the head (this locator, the hello's key, not stale) and a recent quorum of that head's members signing that it is current. A refusal reaches the page as an `IntroductionError` with a `problem` code: `door-squatted`, `door-unproven`, `door-stale`, `link-too-old`. [What each check proves](one-room.md#who-admits-the-arrival)
- **Returning to a seat.** `enterThroughDoor({ …, seat: { identity: room.contact.identity, view: room.view()! }, group: async () => room })` returns a paused or offline member through the door. It answers the coordinator it stored, or a successor the room proves from its stored head; otherwise it ends with `LinkTooOld` and sends nothing.
- **Trickle ICE.** Every link sends its description at once and its candidates as they are found. A carrier does that with `createInvite(…, handCarried: false)`, `answerInvite(…, { handCarried: false })` and `trickle(inviteId, found)`, which the shared exchange (`offerLink`, `answerLink`) calls for doors and introductions. Only a code a person carries (`handCarried`, the default) waits for the browser to finish gathering.
- **Who holds it.** The coordinator that turned the door on, and PIN entrants of this door epoch that consented (`holdDoor`). Only the coordinator turns the door on: `setDoor(true)` from anyone else throws, so a page shows the switch only when `state.coordinator === room.contact.identity`. Any member may turn it off. Each consent is a signature in the certified member list. Among those online, the lowest SHA-512(anchor, epoch, identity) holds the door. A holder that is no longer first passes it (`door-pass`); after a lost socket the next one reopens it within the server's 120 s grace. A door held or taken under another key, or taken under the room's key without a pass and announced by nobody in the room, is a squat: `onNotice("squatted")`, then the room turns its door on again with new words (`"rotated"`). A holder also looks for squatters at the other top-three ranks.
- **Departures.** A member that leaves for good while the door is on makes its words stale: the door admits nobody until the coordinator turns it on again with new words (`"rotated"`) when it is one of the door's holders, or closes it (`"closed"`). A squat is handled the same way, through the coordinator.
- **R2 and coordinators.** A member with `allowDirect: false` coordinates only when no member that allows direct links is online; while it does, it admits nobody new and the door closes.
- **Limits.** The holder refuses after 30 unconfirmed attempts in five minutes, counting admissions that got no valid answer, and runs at most two PIN handshakes at once; a link's door has only the two-in-flight bound. The coordinator queues two door admissions per door and takes the doors in turn, waits 20 s for a sealed answer, and turns a holder whose arrival gave no valid answer away for a minute; the server adds its own per-source and per-door limits.
- **R1.** An operator is one key in the signed directory, whatever origins it lists its stores, signaling and lookup servers at. A browser that reached the operator of the room's link for this room (the coordinator serving the link at its stores, a guest whose introduction ran there or that came in by the link's door) has contacted it and keeps its lookup servers; a member that came in through a member, or back through the members, has not. A member that did not enter through an operator keeps every operator that served the room's door, and the three that rank first for a locator it knows, out of its lookup servers for the life of the room, and uses none until the signed directory names their hosts. Every ICE configuration of the room and its introductions passes this filter (`filterLookup`). A link between members, which may not use a relay, closes when its selected pair runs through one: a relayed candidate at either end, or a remote address the browser shows that is a known relay address (from a grant, the relay role's `addresses` in the signed directory, or a literal address in its relay URLs), whatever type the peer claimed; the member then reaches the others through the coordinator. A peer-reflexive remote, whose address Chromium hides, is accepted: members on one network (mDNS names) and phones behind a carrier's NAT reach each other so. So a member that came in privately never asks that operator for a relay or lookup, and never selects a path through its own relay or to a published relay address. A browser that contacted an operator for the room may use that operator's lookup only as the application allows: `confirmContactedLookup(entries)`, a room option, is given the signed directory entries of the operators it contacted and returns the lookup URLs the person agreed to, such as `consentedLookupUrls(afterIntroduction, entries)` for the introduction lookup consent. Without it nothing is added, and with `useStun: false` it is never asked. That STUN server sees the browser's public address, which a proxy or a VPN can make different from the one its connection to the operator came from. Limit: a malicious member it links to directly learns its address anyway and could route through a relay to show it to the operator; server-side per-grant peer scoping in coturn is the later backstop. [More](one-room.md#r1-for-every-member-and-every-link)

- **Membership records.** Version 6: a newcomer is added (`view.arriving`), then seated by a certified `seat` change (`proveRollingSeat`); every proposed change records the digest of the room state it makes, and a head commits to it, so `rollingStartAt(chain, head)` and `verifyRollingStart(start, anchor, head)` let a verifier begin at any head it trusts. The builders `rollingHandoff`, `rollingDeparture`, `rollingInvitation`, `rollingDoor` and `proveRollingJoin` are asynchronous. [Encoding](wire-format.md#room-membership-records)

Lower layers are exported for tools and tests: `DoorSignaling`, `openDoorSession`, `holdDoorSession`, `DoorRefusals`, `offerLink`, `answerLink`, `admitThroughCarrier`, `joinThroughCarrier`, `LinkCarrier`, `forwardAdmission`, `memoryCarriers`, the `IntroductionCarrier` interface, `ControlLane`, `verifyAdmissionHead`, `packSuccessorProof`, `verifySuccessorProof`, `DoorKeeper`, `doorRank`, `DoorOperators`, `signDoorHeld`, `readDoorHeld`, `signDoorPass` and `readDoorPass`.

## What a page shows: states, steps, notices and problems

A page never shows an internal error's text. Everything the room tells a person is a stable code, and the page words it ([Connection status](../packages/rooms/README.md#connection-status)): `CONNECTION_PROBLEMS` for problems and `ROOM_STEP_CODES` for steps. p2party.com keeps its words in one table, which names no door, coordinator, operator, STUN or TURN.

- **States** (`onState`, `DynamicGroupState`). `phase`: `waiting`, `joining`, `ready`, `electing`, `unavailable`, `closed`. `reconnecting: true` while this member has a room with others in it and no live path to any of them (after a reload, or while a lost link is retried): show "Reconnecting…"; texts queue meanwhile. `checkingReturnHead: true` while a restored member confirms its head; a page serves the room's link only while it is not set (in a room of two it is set only for a coordinator whose standby acknowledged its succession, since 0.24.0-room.8: that member may have taken the room over; otherwise the other member alone cannot have changed the room). `operatorRelay` names the operator whose relay carries this member's link to the coordinator, while it does: the member entered through that operator's door and could not connect directly ([one-room.md](one-room.md#the-relay-of-a-doors-operator-0240-room4)). Lost links and a lost coordinator are retried with backoff by the room itself; `retryLinks()` and `reconnect()` start an attempt at once, for a "Try again" button.
- **Mobile and multi-room recovery.** `recoveryStage` describes the current attempt when all recipients are unreachable. `recovering` lists certified members whose connections are being repaired. An application can keep sending to its other members. Use `canQueueText` with `send(text, queued)` to enqueue during an outage. `pendingTexts` tracks the original recipients still outstanding. Preserve an unconfirmed outcome when the ID appears in `unconfirmedTexts`. Keep every room’s queue and transcript on its own handle. [Recovery example](../packages/rooms/README.md#recover-a-room-when-a-phone-changes-networks)
- **Steps of an entry through a door** (`enterThroughDoor({ onStep })`): `finding`, `checking`, `confirming`, `waiting` (nobody holds the door; it is asked again every 30 s for ten minutes) and `retrying` (an attempt failed and another follows, from 1 s doubling to 15 s). `report` holds the codes to word: `{ problem }` for a retry, `{ problem: "door-absent" }` while waiting.
- **Problems.** `onError(problem)` and every rejected entry carry a code: `problemOf(error)` gives the code of any error, mapping one the room did not raise (a browser's, the introduction module's) to `introduction`, `slow` or `failed`. `retryHelps(problem)` is false for the final ones, which another attempt cannot fix: `door-pin`, `door-squatted`, `door-unproven`, `door-stale`, `door-suite`, `link-too-old`, `retired`, `expired`. For the others the entry has already been retried until its patience ran out: offer "Try again", which calls `enterThroughDoor` again. An arrival whose admission ended before it was seated rejects with `AdmissionEnded` (since 0.24.0-room.7; before, a bare `Error` that read as `failed`): `link` when its link to the coordinator closed first, with the link's reason as `cause`; `retired` when the room removed it; `introduction-ended` when the coordinator refused it or the carrier ended before it was taken back.
- **Door notices** (`door.onNotice`): `squatted`, `rotated`, `closed`, `absent`, and `link-squatted` for the door of an invitation link. `state.door.stale` is set while a departed member's words admit nobody.
- **Received files** (`onFile`): copy or store the file before resolving your callback. Reject if the handoff failed; the SDK keeps the verified bytes for retry.

### Keep a received file for later

`onFile` lends the application a `File` until its callback finishes. A download button may be clicked long after that. To keep the bytes for the life of a browser page, stream them into a new `Blob` inside the callback. A `slice()` or `new File([file], name)` alone can still refer to the temporary file. For persistent storage, finish writing the bytes to the application’s store before returning.

```js
function attachDownloads(groupId, downloads) {
  return async function onFile(sender, progress, transferId) {
    if (!progress?.file || !transferId) return;
    const bytes = await new Response(progress.file.stream()).blob();
    downloads.set(transferId, {
      groupId,
      sender,
      file: new File([bytes], progress.filename, { type: progress.mimeType }),
    });
  };
}
```

Give each room handle its own `downloads` map and message callback. This lets two rooms receive a file with the same name while both are open. Bind each room’s transcript and download buttons to that room’s state. The room’s cryptographic scope also binds the group anchor, sender and recipient. [Group envelopes](#end-to-end-group-envelopes)

## One reader per ciphertext

On the live path every text is sealed for each recipient under that recipient's own content key, from its own envelope capsule, and every file under a per-recipient, per-file key. Each [offline copy](#offline-text-delivery) has its own encryption key too. A member forwarding another recipient's copy cannot open it.

- **Texts.** One cell per recipient on a direct link; through the coordinator, one record with each relayed recipient's part. The receipt is `GroupContentKey.receipt` over the text's id: only that recipient and the author can make it.
- **Files.** The author signs a manifest: file id, name, type, size, chunk size (59,392 bytes) and the SHA-512 Merkle root over the plaintext chunks, each leaf salted with a random per-file value. Each recipient receives the manifest at index 0 and chunk i at index i + 1, with its Merkle path inside the encryption, and checks every chunk against the signed root after decryption, whoever delivered it. It answers with what it misses, acknowledges runs with key tokens and signs a receipt over the root once the file verifies whole.
- **Stores and resume.** Chunks are stored by (author, file id, chunk index): at their offsets in the origin-private file system when the browser offers it, under one directory per room, otherwise in the room's reload store. After a reload on either side the sender seals a fresh key and sends only the chunks the recipient misses. Files above 64 GiB are refused, and at most 16 arrive at once, two per author.
- **Handing a file over.** The recipient records a signed receipt only after `onFile` succeeds, then removes the transfer's stored copy. If the callback rejects, or the tab closes before completion is recorded, another manifest can offer the same verified file again. Use the transfer ID to make your save idempotent. Recovery needs retained browser storage and a returning sender; incomplete transfers are subject to expiry. A room's directory is cleaned of leftovers at startup and removed when the room retires the membership.
- **The swarm path.** A chunk is accepted from any member that sealed it to this recipient under its own key with the author's signed manifest. A later scheduler can therefore let a member that holds chunk i decrypt and verify it, seal it again for one other recipient, and spare the author that upload.

In a room of three, a 39-byte text costs 76,369 bytes per recipient on the wire, refills and receipts included; a member reached through the coordinator, 66,153 and 65,856 bytes on its two hops. A 1 MiB file to two recipients costs its sender 2,491,198 bytes: two copies of 1,245,599 (`tests/browser/roomBytes.browser.mjs`).

## End-to-end group envelopes

A coordinator that forwards group messages should carry ciphertext it cannot open. `createGroupEnvelopes(scope, { wasmBinary }?)` keeps, for each other member, a pool of that member's single-use prekeys: X25519, ML-KEM-1024 and HQC-5 v5.1.0 public keys. The scope names the certified group anchor, the 64-byte SHA-512 of the certified message policy, this member's 64-byte digest and a `sign` callback for its certified group identity. The suite identifier is `GROUP_ENVELOPE_SUITE` (`x25519-mlkem1024-hqc5-v510-envelope-v1`). Pass `wasmBinary`, as for the session's entry points, to build the module and the HQC worker from those bytes with no loader or network, for example in a saved single-file page.

`advertise(peer, 2 | 7)` returns a signed batch that brings the prekeys outstanding at `peer` up to the target, or `null` without signing when enough are outstanding. Send it to that member. The member passes it to `acceptAdvert(from, advert, verify)` with a callback that checks the sender's certified signature. A batch is refused before anything changes when its scope, sender, addressee, sizes or signature are wrong, when it replays identifiers, or when the sender would have more than seven unused prekeys. `available(peer)` counts the prekeys of `peer` this member can still seal to.

A generation is a 6-byte millisecond time followed by 10 random bytes and is compared by time first. A member accepts from a peer only the newest generation it has seen from that peer and refuses one more than five minutes ahead of its own clock. A batch from a newer generation, made after the sender reloaded or reset the pair, replaces the sender's older prekeys and makes this member forget the prekeys it advertised to that sender, so its next `advertise` returns a fresh batch. After `dropPeer(peer)`, only a strictly newer generation from that peer is accepted, and this member starts a newer generation toward it. These floors last as long as the instance.

`advertise` also accepts a target of 1, for a one-time prekey such as a room door's admission prekey. Each content key offers `receipt(data)`, a 64-byte HMAC-SHA-512 token under a key derived from the content key: only the sender and that key's recipients can make one.

`sealKey(id, recipients, signal?)` draws a random content key for the 64-byte message ID and wraps it once per recipient. It spends one prekey of each recipient and waits, abortably, while any recipient has none. Encrypt the content once with `key.seal(index, bytes)`: text uses index 0, a file one index per write. Each index takes exactly one plaintext. Forward the body with exactly one capsule per recipient. The recipient calls `openKey(from, id, capsule)` and `key.open(index, body)`. A successful open erases the prekey secret. Reopening the same sender and ID returns the cached key until `release(from, id)`; the cache keeps 256 keys. A capsule that fails to authenticate leaves the prekey unused. `GroupEnvelopeUnknownKey` means this browser no longer holds the named prekey, for example after a reload; ask the sender to seal again. `dropPeer(peer)` and `destroy()` erase secrets and reject waiting seals. Content indices are safe non-negative integers, up to 2⁵³ − 1.

The envelope provides confidentiality and binds each capsule to the sender digest, the recipient, the prekey's generation and identifier and the message ID. It does not authenticate the sender or the body. Sign the plaintext with the sender's own identity and verify that signature after `openKey` and `open`, before using the data; p2party.com signs its texts and file writes and checks a hash of each whole file. Detecting truncation of multi-part content is likewise the caller's job. A relay that knows a recipient's advertised public keys can spend that recipient's prekeys with bogus capsules. That amounts to dropping the messages, and the caller's re-seal path recovers them.

An advertisement is `version(1) ‖ groupAnchor(64) ‖ policyDigest(64) ‖ from(64) ‖ to(64) ‖ generation(16) ‖ count(1)`, then per prekey `id(8) ‖ x25519(32) ‖ mlkem1024(1,568) ‖ hqc5(7,237)`, then a `u16` signature length and the signature: 274 + 8,845 n bytes plus the signature. A capsule is `id(8) ‖ ephemeral x25519(32) ‖ ML-KEM ciphertext(1,568) ‖ HQC ciphertext(14,421) ‖ nonce(12) ‖ wrapped key(48)`, 16,089 bytes per recipient. The wrap key is HKDF-SHA-512 over all three shared secrets, bound to the scope, both members, the prekey's generation and identifier, the message ID, all three public keys and all three ciphertexts. The sender encapsulates to each prekey as soon as its advertisement arrives, so `sealKey` only derives the wrap key and encrypts. An instance keeps at most 64 such precomputed encapsulations, about 1 MiB, and wipes each when it is used, when a newer generation replaces its prekey, and on `dropPeer` and `destroy`. Measured in headless Chromium 159 on an Apple M2 Max, HQC-5 takes 2.2 ms per key pair, 4.3 ms per encapsulation and 8.9 ms per decapsulation. Browsers run HQC in a pool of up to four workers, one fewer than the logical cores. Decapsulations from one sender run in order, those from different senders in parallel; advertisements and seals never wait for them.

## Hop records

Sealed content (texts, file manifests and chunks, door secrets) fills uniform 65,490-byte cells of the hop session. Everything else travels as unpadded control records under AES-256-GCM keys the hop session exports (`exportSecret`), one per direction, numbered and accepted only in order. A record with another number than the next closes the link with `ControlRecordOutOfOrder`, which keeps `got`, `expected` and `lastSent` (the number of the last record this end sent on the lane, -1 before its first) as the link's cause. [Wire format](wire-format.md#peer-hosted-room-hops)
