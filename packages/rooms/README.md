# @p2party/rooms

Rooms kept by their members: created in a browser, entered by an invitation link or by two words and a PIN at a door one member holds on a signaling server (protocol 8). Every text and file is sealed for one recipient alone, and every file chunk is checked against its author's signed root. The package owns the links, the door, the encryption and the files; the application owns the page.

`purge()` deletes the identity and everything the rooms keep in this browser. `./words` is the room words list, small enough for a page that only suggests words.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Room API](../../docs/room-api.md) · [Design and wire](../../docs/one-room.md)

## Entries

| Import                 | What it holds                                                                                                                                                      |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@p2party/rooms`       | `configureRoom`, `createDynamicGroup`, `joinByLink`, `enterThroughDoor`, invitations, reloads, envelopes, `purge` and the rest. [Room API](../../docs/room-api.md) |
| `@p2party/rooms/words` | `suggestRoomWords` and the room words list.                                                                                                                        |

It imports `@p2party/crypto`, `@p2party/protocol`, `@p2party/session` and `@p2party/net` by name and never bundles them, so an application holds one copy of each and one WebAssembly loader.

## Codes, not words

A room tells the page what happens and what failed as codes, never as sentences, so each application words them in its own language and tone. No error's own text is meant for a person.

- **Failures** are a `ConnectionProblem` (every code is in `CONNECTION_PROBLEMS`): `problemOf(error)` gives the code of any error, mapping one the room did not raise to `introduction`, `slow` or `failed`, and `retryHelps(problem)` says whether another attempt can help. `createDynamicGroup({ onError })` receives the code alone. An entry rejects with an `IntroductionError` (`DoorAbsent`, `DoorPinRefused`, `AdmissionEnded` and the rest), whose `problem` is the code.
- **Steps** are reported as a `RoomStepReport`, `{ code?, problem?, retryAt? }`: `code` is a `RoomStepCode` (all in `ROOM_STEP_CODES`), `problem` a failure that caused the step, and `retryAt` when the room tries again by itself (an introduction that is `full`). `enterGroup` and `listenForGuest` call `onStep(report)`, and an empty report means the step ended; `enterThroughDoor` and `joinByLink` call `onStep(step, report)`, with `step` one of `finding`, `checking`, `confirming`, `waiting`, `retrying`, `direct` and, for a link, `introducing`. `connectBlindPeer` reports its stage (`discovery`, `identity`, `exchange`, `route`, `certificate`, `handshake`), and a `DoorKnockEnded` has a `code` (`absent`, `refused`, `busy`, `done`, `interrupted`).
- **A volunteer's introduction** ends with a `VolunteerProblem`: `expired`, `unreachable`, `limit`, `link` or `failed`.

p2party.com keeps its words for every code in one table of its own.

## Across a reload

A room keeps its member's identity and its records in IndexedDB (`GroupReload`), and the page decides how long a reload may take and where it keeps what opens the room again. The room names no storage key and keeps no timing.

```js
import { GroupReload, readVaultClaim } from "@p2party/rooms";

const lifetime = { lifetimeMs: 15 * 60_000 }; // the page's choice
const vault = await GroupReload.create(identity, certificate, lifetime);
// Leaving: the page's own state, with the claim that opens the vault once.
const snapshot = vault.snapshot({ state: room.checkpoint() });
// Back again: read what was kept, then open the vault with it.
const claim = readVaultClaim(kept, lifetime);
const { vault: again, identity: same } = await GroupReload.restore(
  claim,
  lifetime,
);
```

`snapshot` returns the page's object with `id`, `claim`, `key` (hex) and `expires` added, or `undefined` once the vault has expired; nothing is stored. `restore` spends the claim, so a copy of the tab cannot open the vault a second time. `renew()` extends the vault by its lifetime. p2party.com keeps its snapshots in sessionStorage under `GROUP_HANDOFF_KEY`, which `purge()` removes with the keys of earlier releases (`RETIRED_HANDOFF_KEYS`).

## Install

Every `@p2party` package is the tarball of its GitHub release, named by its URL. npm 12 installs a package from a URL only when `allow-remote` lets it. Set, in the application's `.npmrc`:

```ini
allow-remote=root
```

With `root`, npm installs a URL only when the application's own `package.json` lists it, so list every `@p2party` package the application receives, the ones this package uses as well:

```json
{
  "dependencies": {
    "@p2party/rooms": "https://github.com/p2party/p2party-js/releases/download/rooms-v0.1.0/p2party-rooms-0.1.0.tgz",
    "@p2party/crypto": "https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.0/p2party-crypto-0.1.0.tgz",
    "@p2party/protocol": "https://github.com/p2party/p2party-js/releases/download/protocol-v0.1.0/p2party-protocol-0.1.0.tgz",
    "@p2party/session": "https://github.com/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
    "@p2party/net": "https://github.com/p2party/p2party-js/releases/download/net-v0.1.0/p2party-net-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-rooms-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/rooms@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rooms": "https://cdn.p2party.com/rooms@0.1.0/rooms.mjs",
      "@p2party/rooms/words": "https://cdn.p2party.com/rooms@0.1.0/words.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.0/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.0/protocol.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/session/identity": "https://cdn.p2party.com/session@0.1.0/identity.mjs",
      "@p2party/crypto/wordlist.json": "https://cdn.p2party.com/crypto@0.1.0/wordlist.json"
    }
  }
</script>
<script type="module">
  import * as rooms from "@p2party/rooms";
  import { suggestRoomWords } from "@p2party/rooms/words";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
