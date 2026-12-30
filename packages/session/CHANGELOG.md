# Changelog

All notable changes to `@p2party/session` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.2]

- Use Crypto 0.1.5 for the session and identity APIs.

## [0.1.1]

- Update the exact protocol dependency to 0.1.5.

## [0.1.0]

The first release as a package of its own. Nothing on the wire or in storage changes against `p2party` 0.24.1: an identity stored by 0.24.1 opens as it was.

- `VERSION`, exported by the main entry `@p2party/session`, is this package's version.
- ES modules, also to TypeScript: every declaration file is an `.d.mts`, whose relative imports name `.mjs` files, so TypeScript reads each as an ES module. It type-checks the package with `skipLibCheck` off under `bundler`, `preserve`, `node16`, `node18`, `node20` and `nodenext` module settings, and refuses `import session from "@p2party/session"`, as Node does. No entry has a default export; import its names.
- The session of the `p2party` SDK (`p2party/session` in 0.24.1), released on its own, with the former main entry `p2party` as `./identity` and the contact verifier as `./contact-verifier`.
- What 0.24.1's `p2party/session` exported from other layers is now exported there only:
  - `@p2party/protocol`: `PROTOCOL_VERSION`, `WIRE_CHUNK_FRAME_LEN`, `DOOR_PROTOCOL_VERSION`, `readServerDescriptor`, `relayAddresses`, `canonicalIp`, and the types `ServerDescriptor` and `DirectoryRoles`;
  - `@p2party/net`: `loadDirectory`, `pick`, `pickForRoom`, `roomInstanceScore`, `solveAdmissionWork`, the relay grants (`createSeatRelayIssuer`, `createSignalingRelayIssuer`, `handleRelayReply`, `readRelayGrant`, `relayElapsedMs`, `retryRelayReturn`, `RelayRefusal`, `HOSTED_RELAY_LIFETIME_MS`), the ICE helpers (`directIceConfiguration`, `hasRelayCandidate`, `observeIceConnection`, `selectedIcePair`, `throughRelay`) and their types;
  - `@p2party/rooms`: the group envelopes (`createGroupEnvelopes`, `GroupEnvelopeUnknownKey`, `GROUP_ENVELOPE_SUITE`) and the words-and-PIN door keys (`createOneRoomDoor`, `deriveOneRoomDoor`, `oneRoomLocator`, `oneRoomLocatorCommitment`, `ONE_ROOM_KEY_DOMAIN`);
  - `@p2party/crypto`: `setWasmSourceUrl`, which `./identity` also exports.
- The file codec's names no longer name rooms: `createRoomFileCodec` is `createFileCodec`, `MAX_ROOM_FILE_WRITE` is `MAX_FILE_WRITE` and the type `RoomFileProgress` is `FileProgress`. The old names are gone.
- The type `RoomPqMode` is now `PqMode`. A session given an unknown post-quantum mode or ratchet root suite throws `pqMode: unsupported PQ mode` or `pqMode: unsupported ratchet root suite`, no longer `roomPolicy: …`.
- `purge` moves to `@p2party/rooms`, which knows what the rooms store. `./identity` keeps `purgeIdentity`, which deletes the identity alone. `purgeStorage(targets, forget)`, which deletes the identity and exactly the databases, directories and rows the caller names, is in `./internal`, an entry for `@p2party/rooms` only (`"p2party": { "internal" }` of `package.json`): an application that deleted the identity with it could leave the rooms' storage behind. `./internal` is not covered by semver; it may change in any release, including a patch. Both arguments are required, and it deletes nothing when one is missing or malformed (a `TypeError`).
- `./identity` has no default export, as no entry of the packages has: import its names, or `p2party`, the object that holds them all (0.24.1's default export of `p2party`).
- The identity database's worker ships once, inside `./identity`, which starts it from a `blob:` URL, as 0.24.1's `p2party` did; a page's Content-Security-Policy must allow `worker-src blob:`. 0.24.1's tarball also held the worker as `lib/db.worker.js`, which nothing loaded, and the CDN served that file as `db.worker.js`; this package ships no such file.
- `idb`, which the identity database's worker uses, is inlined into that worker alone: `package.json` names the worker (`"p2party": { "inlines": { "idb": { "into": "src/db/db.worker.ts" } } }`), and the lint rule and the build refuse an import of `idb` by any file an entry reaches. No entry carries a copy of it.
- The identity database worker starts on the first database call. Importing `./identity` in Node threw `Worker is not defined`; it now loads, and each database call there rejects with `DatabaseWorkerError`, which takes an optional `{ cause }`. A page that never touches the identity starts no worker. When the worker cannot start, the error says that the page's Content-Security-Policy most likely lacks `worker-src blob:`, and carries the browser's error event or exception as its `cause`; 0.24.1 said only `the database worker failed: unknown error`.
- Its SHA-512 digests, its checkpoint encoding and the CPace channel input use `sha512`, `ByteWriter`, `ByteReader` and `joinBytes` of `@p2party/crypto`, and its random handshake ids, contact signing seeds and chunk padding `randomBytes`; the bytes are those of 0.24.1 (`tests/hashVectors.test.ts`). One fix: a file given as a `Uint8Array` that views part of a larger buffer is hashed as the view, not as the whole buffer, so its receiver's check passes.
- `p2party.VERSION` of `./identity` is this package's version.
- ES modules only: the CommonJS builds of 0.24.1's `p2party` and `p2party/session`, and its script-tag bundle `p2party.min.js`, have no successor.
