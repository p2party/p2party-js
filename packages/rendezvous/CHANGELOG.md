# Changelog

All notable changes to `@p2party/rendezvous` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.3]

- Update the exact Crypto, Session and Net dependencies. No changes to the introduction protocol.

## [0.1.2]

- Blind WebRTC offers and answers no longer wait for a stalled interface once a candidate is available. Gathering ends at completion or 1.5 seconds after the first candidate; later candidates are not sent.

## [0.1.1]

- Update the exact protocol, session and net dependencies used for introductions.

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/rendezvous`, is this package's version.
- ES modules, also to TypeScript: every declaration file is an `.d.mts`, whose relative imports name `.mjs` files, so TypeScript reads each as an ES module. It type-checks the package with `skipLibCheck` off under `bundler`, `preserve`, `node16`, `node18`, `node20` and `nodenext` module settings, and refuses `import rendezvous from "@p2party/rendezvous"`, as Node does. No entry has a default export; import its names.
- The blind rendezvous client and store wire of the `p2party` SDK, released on their own.
- `bytesEqual` is `@p2party/crypto`'s; this package no longer exports a copy. Its byte joins, comparisons, hex and base64url are the one implementation each in `@p2party/crypto`, `@p2party/protocol` and the platform; `base64urlNoPadDecode` accepts and refuses what it did, with the same messages.
- The canonical schema writes and reads through `ByteWriter` and `ByteReader` of `@p2party/crypto`, with the same bytes and the same refusals; a decoded byte string is a copy, never a view of the input. `hashRoomPolicyV2` uses `sha512`, `roomPoliciesEqualV1` the constant-time `bytesEqual`, and the carrier's dummy bodies, fragment ids and pairing randomness `randomBytes`.
