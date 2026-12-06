# Source layers

The SDK is a set of packages in `packages/`, one per layer, each released on its own with its own version. A package imports only the packages under it, by name, so the cryptography can be read, used and audited without the rooms, and the session without WebRTC. The lint enforces this: `npm run lint`, and so `npm run check`, fails on an import that points up or around a package's boundary.

| Layer | Package               | Directory             |  Lines | What it holds                                                                                                                                                                                                                               | May import                     |
| ----- | --------------------- | --------------------- | -----: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| 0     | `@p2party/crypto`     | `packages/crypto`     |  7,186 | The WASM module and its loader, C sources, build, provenance and SRI; ML-KEM, HQC, X25519, Ed25519, CPace, Argon2id, XChaCha20-Poly1305, HPKE, SHA-512 streams and Merkle trees; the message KEM worker; the recovery phrase.               | nothing                        |
| 0     | `@p2party/protocol`   | `packages/protocol`   |    952 | Wire constants and limits, chunk metadata, message types, the operator descriptor rules (`readServerDescriptor`, `relayAddresses`), IP canonicalization. Pure, no I/O.                                                                      | nothing                        |
| 1     | `@p2party/session`    | `packages/session`    | 12,240 | The protocol-4 handshake, the Double Ratchet, post-quantum healing, confirmed message channels, padded chunk framing and file codec, contact signatures; `./identity`, the identity database with its worker (`db/`); `./contact-verifier`. | crypto, protocol               |
| 2     | `@p2party/net`        | `packages/net`        |  1,265 | The signed directory client, admission work, relay grants, ICE configuration and observation, SDP fingerprints.                                                                                                                             | crypto, protocol, session      |
| 3     | `@p2party/rendezvous` | `packages/rendezvous` | 36,777 | The blind rendezvous client: carrier, pair driver, store client, schemas and the WebRTC provider.                                                                                                                                           | crypto, protocol, session, net |
| 3     | `@p2party/rooms`      | `packages/rooms`      | 25,780 | Rooms kept by their members: coordinator election, doors, seats, admission, rolling group keys, group envelopes, room files, volunteers, lookup and diagnostics; `purge()`; `./words`.                                                      | crypto, protocol, session, net |
|       | `@p2party/wallet`     | `packages/wallet`     |  1,564 | The testnet wallet without its pages: the backup, keys, ledger reader and payment requests. JavaScript, with no build.                                                                                                                      | no other package of this repo  |

Lines count the TypeScript of each `src/`, tests excluded (the wallet: its JavaScript). crypto and protocol are both the floor: neither imports the other. A package may import a layer under it only if its `package.json` lists it: net lists crypto and protocol, and so uses nothing of the session today. rendezvous and rooms do not import each other. The wallet uses `@p2party/ledger-client`, which is released from p2party-server.

## The rules

- **Up is refused.** The rule (`scripts/layerRule.mjs`, run by `npm run lint`) reads each import of every `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs` and `.cjs` file under `packages/*/src/` and classifies what it reaches. It checks static imports, `export … from`, dynamic `import()`, `import()` types, `import x = require()`, `require()` and triple-slash path references. A dynamic import whose path is only known at run time is refused. `tests/layers.test.ts` lints a few lines at a time as if they were in a given file, including each spelling a review got past an earlier version of the rule.
- **Another package by its name and an entry it exports.** `@p2party/session` or `@p2party/session/identity`, never `@p2party/session/src/…` nor a relative path into its folder, and only a package that the importing package's `package.json` lists as a dependency. A package never bundles the packages it uses, so an application holds one copy of each and one WASM loader.
- **Only known packages.** A directory of `packages/` that is not in the table above is refused.
- **A relative import stays in its own `src/`,** except the package's own `package.json`, and names a file, never a folder. Paths use `/` only; TypeScript and rollup read `\` as a separator too.
- **No server in the client.** Any other import names a Node built-in (`node:…`) or a package that the importing package's `package.json` declares; there are no path aliases, which would reach a package the rule cannot see. A package never imports itself by name. The rendezvous store server (`server/store/`: core, HTTP handler, persistence, SQLite) runs under Bun and imports the packages it shares; no package reaches it.
- **The database worker starts on first use.** Importing `@p2party/session/identity` in Node, or in a page that never touches the identity, starts no worker. Where no worker can start, each database call rejects with `DatabaseWorkerError`. `packages/session/tests/nodeImport.test.ts` bundles the session, identity and contact-verifier entries for Node and imports them.
- **A purge is told what to delete.** The identity database's worker knows only its own database. `purgeStorage(targets)` of `@p2party/session/identity` deletes the identity and the databases and directories a caller names; `purge()` of `@p2party/rooms` names the rooms' (`ROOM_PURGE_TARGETS` of `packages/rooms/src/browserStorage.ts`).

In the repository the packages name each other by exact version, and npm links the workspaces. A source condition, `p2party-source`, points each entry at its TypeScript for the type checker and the tests; the release removes it. [Releasing](releasing.md)

## Entries

| Entry                               | Built from                                | Contents                                                                                             |
| ----------------------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `@p2party/crypto`                   | `packages/crypto/src/index.ts`            | The cryptography; `./libcrypto.wasm`, `./libcrypto.provenance.json` and `./wordlist.json` beside it. |
| `@p2party/protocol`                 | `packages/protocol/src/index.ts`          | The wire constants and descriptor rules.                                                             |
| `@p2party/session`                  | `packages/session/src/index.ts`           | The session, for any transport.                                                                      |
| `@p2party/session/identity`         | `packages/session/src/identity.ts`        | Identity, recovery backup, `purgeIdentity`, `purgeStorage`, errors.                                  |
| `@p2party/session/contact-verifier` | `packages/session/src/contactVerifier.ts` | Contact signature checks, for servers.                                                               |
| `@p2party/net`                      | `packages/net/src/index.ts`               | The network clients.                                                                                 |
| `@p2party/rendezvous`               | `packages/rendezvous/src/index.ts`        | The blind rendezvous client.                                                                         |
| `@p2party/rooms`                    | `packages/rooms/src/index.ts`             | The rooms and `purge()`, one file per module under `lib/`.                                           |
| `@p2party/rooms/words`              | `packages/rooms/src/words.ts`             | Word suggestions for the words-and-PIN door.                                                         |
| `@p2party/wallet/…`                 | `packages/wallet/src/`                    | One entry per module; see [its README](../packages/wallet/README.md).                                |

The browser discovery example (`examples/browser-rendezvous/`) bundles `@p2party/rendezvous`: `trial.ts` for a page that reaches real stores, and `localTrial.ts`, the one-tab trial, which is the only browser module that contains the store server.

`packages/rooms/tests/support/roomTesting.ts` holds the helpers that tests use to drive a room. It is not shipped.
