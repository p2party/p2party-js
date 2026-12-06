# Changelog

All notable changes to `@p2party/rooms` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

The first release as a package of its own. Nothing on the wire, in storage or in an invitation changes against `p2party` 0.24.1.

- `VERSION`, exported by the main entry `@p2party/rooms`, is this package's version.
- The rooms of the `p2party` SDK (`p2party/room` in 0.24.1), released on their own, with the room words list (`p2party/room-words`) as `./words`.
- The rooms import the session, the network clients, the wire formats and the cryptography by name. `enterThroughDoor` and `joinByLink` no longer take `sdk` or `module`: remove both from every call. A room loads its group envelopes by itself; `createDynamicGroup({ envelopes })` replaces them, for tests only.
- The group envelopes (`createGroupEnvelopes`, `GroupEnvelopeUnknownKey`, `GROUP_ENVELOPE_SUITE`) and the words-and-PIN door keys (`createOneRoomDoor`, `deriveOneRoomDoor`, `oneRoomLocator`, `oneRoomLocatorCommitment`, `ONE_ROOM_KEY_DOMAIN`) are exported here only, no longer by the session.
- `purge()` is here: it deletes the identity and everything the rooms keep in this browser, as 0.24.1's `p2party` did.
- 0.24.1's `p2party/room-testing` is test code now, not an entry.
