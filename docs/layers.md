# Source layers

The SDK's sources are split into layers. A module imports only its own layer and the layers under it, so the cryptography can be read, used and audited without the rooms, and the session without WebRTC. The lint enforces this: `npm run lint`, and so `npm run check`, fails on an import that points up.

| Layer | Directory        |  Lines | What it holds                                                                                                                                                                                               | Imports                                              |
| ----- | ---------------- | -----: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| 0     | `src/crypto`     |  7,094 | The WASM module and its loader, provenance and SRI; ML-KEM, HQC, X25519, Ed25519, CPace, Argon2id, XChaCha20-Poly1305, HPKE, SHA-512 streams and Merkle trees; the message KEM worker; the recovery phrase. | nothing outside itself                               |
| 0     | `src/protocol`   |    961 | Wire constants and limits, chunk metadata, message types, the operator descriptor rules (`readServerDescriptor`, `relayAddresses`), IP canonicalization. Pure, no I/O.                                      | nothing outside itself                               |
| 1     | `src/session`    | 11,951 | The protocol-4 handshake, the Double Ratchet, post-quantum healing, confirmed message channels, padded chunk framing and file codec, contact signatures, and the identity database with its worker (`db/`). | crypto, protocol                                     |
| 2     | `src/net`        |  1,262 | The signed directory client, admission work, relay grants, ICE configuration and observation, SDP fingerprints.                                                                                             | crypto, protocol, session                            |
| 2     | `src/rendezvous` | 36,653 | The blind rendezvous client: carrier, pair driver, store client, schemas and the WebRTC provider.                                                                                                           | crypto, protocol, session, net                       |
| 3     | `src/rooms`      | 25,685 | Rooms kept by their members: coordinator election, doors, seats, admission, rolling group keys, group envelopes, room files, volunteers, lookup and diagnostics.                                            | the layers under it, through `src/rooms/sdk.ts` only |
|       | `src/entries`    |    367 | The package entry points.                                                                                                                                                                                   | any layer                                            |

Lines count the TypeScript of each directory, tests excluded. crypto and protocol are both the floor: neither imports the other. The two layer 2 directories are ordered: rendezvous may use net, net never uses rendezvous.

## The rules

- **Up is refused.** The rule (`scripts/layerRule.mjs`, run by `npm run lint`) resolves each relative path against the importing file and classifies what it reaches, so no spelling of the path gets past it. It checks static imports, `export … from`, dynamic `import()`, `import()` types, `import x = require()`, `require()` and triple-slash path references, in every `.ts`, `.tsx`, `.mts`, `.cts`, `.js` and `.mjs` file of `src/`. A dynamic import whose path is only known at run time is refused. `tests/layers.test.ts` lints a few lines at a time as if they were in a given file, including each spelling a review got past the first version of the rule.
- **Only known layers.** A file of `src/` outside the seven directories above is refused, and so is an import that reaches one.
- **A layer is imported by a file, never its folder.** In the package, `"../session"` resolves to `lib/session.js`, the bundle beside `lib/session/`, and its types are lost; `"../session/index"` does not.
- **Rooms see one door down.** A room module imports the layers under it only through `src/rooms/sdk.ts`, which names what rooms use from the index of each (`src/crypto/index.ts`, `src/protocol/index.ts`, `src/session/index.ts`, `src/net/index.ts`) and nothing deeper. The room build replaces those four indices with `p2party/session`, so a page that loads both entries holds one copy of the layers and one WASM loader.
- **No server in the client.** Nothing in `src/` imports anything outside `src/` but `package.json`, nor the package by its own name. Any other import names a Node built-in (`node:…`) or a package that `package.json` declares: there are no path aliases, which would reach a layer the rule cannot see. Paths use `/` only; TypeScript and rollup read `\` as a separator too. The rendezvous store server (`server/store/`: core, HTTP handler, persistence, SQLite) runs under Bun and imports the client layers it shares.
- **The database worker starts on first use.** Importing `p2party` in Node, or in a page that never touches the identity, starts no worker. Where no worker can start, each database call rejects with `DatabaseWorkerError`. `tests/entries/nodeImport.test.ts` bundles the main, session and contact-verifier entries for Node and imports them.
- **A purge is told what to delete.** The identity database's worker knows only its own database. The main entry's `purge()` passes it the rooms' reload database and file directories (`ROOM_PURGE_TARGETS` of `src/rooms/browserStorage.ts`).

## Entries

| Package entry              | Built from                       | Contents                                                                |
| -------------------------- | -------------------------------- | ----------------------------------------------------------------------- |
| `p2party`                  | `src/entries/index.ts`           | Identity, recovery backup, purge, errors, `VERSION`.                    |
| `p2party/session`          | `src/entries/session.ts`         | Everything under the rooms: `src/rooms/sdk.ts`, the four layer indices. |
| `p2party/contact-verifier` | `src/session/contactVerifier.ts` | Contact signature checks, for servers.                                  |
| `p2party/room-words`       | `src/entries/roomWords.ts`       | Word suggestions for the words-and-PIN door.                            |
| `p2party/room`             | `src/entries/room.ts`            | The rooms, one file per module under `lib/rooms/`.                      |

The rendezvous layer has no package entry. The browser discovery example (`examples/browser-rendezvous/`) bundles it: `trial.ts` for a page that reaches real stores, and `localTrial.ts`, the one-tab trial, which is the only browser module that contains the store server.

`tests/support/roomTesting.ts` holds the helpers that tests use to drive a room. It is not shipped.

## What is next

These layers are the seams along which the SDK is to be split into packages under `@p2party/`, each with its own version. [Roadmap](../ROADMAP.md#near-term)
