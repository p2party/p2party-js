# Changelog

All notable changes to `@p2party/rooms` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.10]

- Reduce file acknowledgment work, load saved attachments on demand, and include the original recipient list with pending texts. Request larger pages where supported and honor each store’s retry delay independently.
- Add optional offline text delivery with `createTextBoard` and a `GroupReload` vault. Members exchange pickup keys while connected. A returning member can recover signed texts for up to 24 hours, even when the sender is gone. Files and calls stay on the live path.
- Publish encrypted copies to one or two public feeds. Reads use a shared sequence of records and carry no room or member identifiers. Operators can still observe IP addresses, timing and unpadded sizes. Members can opt in to holding extra encrypted copies for other members with `volunteerTexts`.
- Report peers with pickup keys in `offlinePeers` and recipients whose copies all configured stores accepted in `pendingTexts[].stored`. They remain in `waiting` until a live receipt or a membership change resolves delivery. Optional `textAlerts` callbacks let applications request a generic push alert after storage.
- Remove each stored copy after verified pickup or a live receipt. Retry cleanup after a failed request and notify volunteers. The deletion proof can link the requesting network address to an encrypted copy.
- Allow `GroupReload.restore` to take a new lifetime for the next claim. The current claim remains single-use and must still be valid under its original lifetime.

## [0.1.9]

- Send a file's receipt only after your `onFile` callback has succeeded. In 0.1.8 a callback that rejected still deleted the stored copy and left a signed receipt behind, so a later offer of the same file was answered with that receipt although your application had not kept it. Now the verified file stays stored until the callback succeeds, and another offer of the same file runs the callback again.
- Resume an interrupted file more safely. Without the origin-private file system, each verified chunk and the resume record are saved in one transaction. A stored file shorter than its record is discarded and fetched again, and a sender sends again any chunk a resumed recipient reports missing, even one it had counted as delivered. A file whose chunks were all saved before a reload is handed over and receipted when it is offered again. Leftover chunks that belong to no resumable transfer are removed at startup.
- Report a failure to save a partly received file when a room closes, as the `failed` problem, instead of ignoring it.
- If you build a `FileReceiver` with your own storage, add `putAll` and `fileChunkIds` to it, and accept the resume record as the third argument of `ChunkStore.put`. `GroupReload` has both.

## [0.1.8]

- Reconnect after a host reload, including repeated reloads and rooms whose guests can only reach the host. A returning coordinator can reconnect seated members without admitting new ones while it checks the room's membership.
- Send encrypted live audio and video without cell padding. Their sizes and timing are visible; text and file contents still use padded cells. Keep listening choices across brief disconnects and renew call keys without ending the call.
- Report time spent solving the admission puzzle and when the first store read completes. Start file sends to reachable recipients without waiting for the slowest recipient's turn.

## [0.1.7]

- A member can accept a specific peer’s voice or video share while keeping their own microphone and camera off. Incoming invitations use the established room connection.

## [0.1.6]

- Add opt-in Opus and VP8 calls with per-recipient encrypted frames and authenticated room signaling. Lower video quality under congestion, pause video to protect voice, and restore it automatically as the link recovers.

## [0.1.5]

- A certified standby in a two-person room can take over promptly when the host closes its peer transport. A temporary network interruption keeps the longer recovery window.
- A reloading host can use the configured fast return through a previously contacted signaling server. The returning member checks the ticket for that particular connection when it verifies the successor’s invitation.

## [0.1.4]

- Start authorized operator recovery sooner after a confirmed peer connection loss, while giving a responding peer time to finish its handshake.
- Applications can select fast guest reloads. A returning member tries a previously contacted operator’s signaling door, then uses its blind introduction if the door cannot reconnect it.
- Add opt-in voice and video over existing room connections, per-peer playback preferences, playback reports and microphone levels.
- Use the existing SDK cryptography when native Ed25519 or X25519 is unavailable.

## [0.1.3]

- Check the authenticated connection when a tab wakes or its network comes back online. A missing reply starts recovery while the original connection can still answer.
- An online coordinator gives a disconnected guest time to return. A returning member gives an accepted relay-assisted connection one bounded opportunity to finish before electing a replacement host.

## [0.1.1]

- Recover a direct connection through a surviving stream, a third member, or a separately authenticated shared room. The optional protocol capabilities work alongside older clients.
- Try a separate TURN signaling channel before using an eligible operator relay for room data. Relayed room links continue trying direct ICE and return their grants when direct connectivity resumes.
- Report recovery progress and partial reachability. Text can queue for its original recipients while a certified seat reconnects. A recipient leaving before confirmation is recorded in the sender’s delivery state.

## [0.1.0]

The first release as a package of its own. Nothing on the wire, in storage or in an invitation changes against `p2party` 0.24.1.

- `VERSION`, exported by the main entry `@p2party/rooms`, is this package's version.
- ES modules, also to TypeScript: every declaration file is an `.d.mts`, whose relative imports name `.mjs` files, so TypeScript reads each as an ES module. It type-checks the package with `skipLibCheck` off under `bundler`, `preserve`, `node16`, `node18`, `node20` and `nodenext` module settings, and refuses `import rooms from "@p2party/rooms"`, as Node does. No entry has a default export; import its names.
- The rooms of the `p2party` SDK (`p2party/room` in 0.24.1), released on their own, with the room words list (`p2party/room-words`) as `./words`.
- `./words` suggests words from `ENGLISH_WORDLIST` of `@p2party/crypto` and carries no list of its own, so a page that loads it from the CDN also maps `@p2party/crypto`.
- The rooms import the session, the network clients, the wire formats and the cryptography by name. `enterThroughDoor` and `joinByLink` no longer take `sdk` or `module`: remove both from every call. A room loads its group envelopes by itself; `createDynamicGroup({ envelopes })` replaces them, for tests only.
- The group envelopes (`createGroupEnvelopes`, `GroupEnvelopeUnknownKey`, `GROUP_ENVELOPE_SUITE`) and the words-and-PIN door keys (`createOneRoomDoor`, `deriveOneRoomDoor`, `oneRoomLocator`, `oneRoomLocatorCommitment`, `ONE_ROOM_KEY_DOMAIN`) are exported here only, no longer by the session.
- `purge()` is here: it deletes the identity and everything the rooms keep in this browser, as 0.24.1's `p2party` did.
- Every SHA-512 of the rooms is `sha512` of `@p2party/crypto`, every fresh array of random bytes is its `randomBytes`, and the Merkle hashes join their parts with `joinBytes`; the digests are those of 0.24.1 (`tests/hashVectors.test.ts`). A file chunk's Merkle root is compared with the constant-time `bytesEqual`, as every comparison of the packages is, though the root is public.
- **Codes, not words.** The rooms report codes and the application words them. `connectionProblemWords`, `roomStepWords` and `describeProblem` are gone: `CONNECTION_PROBLEMS`, `ROOM_STEP_CODES`, `problemOf` and `retryHelps` replace them. `onStep` of `enterGroup` and `listenForGuest` receives a `RoomStepReport` (`{ code?, problem?, retryAt? }`) in place of a sentence and a problem; `onStep` of `enterThroughDoor` and `joinByLink` receives `(step, report?)` in place of `(step, detail?, problem?)`; `onError` of `createDynamicGroup` receives the problem alone; `connectBlindPeer`'s `onProgress` receives the stage; a volunteer's `onError` receives a `VolunteerProblem`. An `IntroductionError`'s message is `p2party room: <problem>`, and a `DoorKnockEnded` has a `code`.
- **The page keeps a reload.** `GroupReload.create` and `GroupReload.restore` take the page's `{ lifetimeMs }`; `vault.snapshot(state)` returns the page's state with the claim that opens the vault again, and `readVaultClaim` checks one the page kept. `vault.handoff`, `takeGroupHandoff`, `forgetRetiredHandoffs`, `ROOM_RELOAD_MINUTES`, `roomReloadDeadline`, `freshRoomReload` and `isDocumentReload` are the application's now (p2party.com keeps them). `GROUP_HANDOFF_KEY` and `RETIRED_HANDOFF_KEYS` stay, for `purge()`. A coordinator keeps a seat nobody took for 15 minutes unless `seatWaitMs` says otherwise.
- 0.24.1's `p2party/room-testing` is test code now, not an entry.
- A volunteer that cannot forward a record, because the other person's connection holds as much unsent data as it may, ends the introduction with its own `VolunteerProblem`, `buffer`. 0.24.1 reported it as "The peer connection reached its buffer limit.", which a page that matched "limit" worded as the forwarding limit; a code of its own lets a page keep those words. `LinkOptions.onFailure` receives the code as its second argument.
- `hex` and `unhex`, which 0.24.1's `p2party/room` exported from its volunteer channels, are gone: the platform has both. Write `bytes.toHex()` for `hex(bytes)` and `Uint8Array.fromHex(text)` for `unhex(text)` (Node 26, Bun, and current Chromium, Firefox and Safari).
