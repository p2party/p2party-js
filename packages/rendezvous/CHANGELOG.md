# Changelog

All notable changes to `@p2party/rendezvous` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/rendezvous`, is this package's version.
- The blind rendezvous client and store wire of the `p2party` SDK, released on their own.
- `bytesEqual` is `@p2party/crypto`'s; this package no longer exports a copy. Its byte joins, comparisons, hex and base64url are the one implementation each in `@p2party/crypto`, `@p2party/protocol` and the platform; `base64urlNoPadDecode` accepts and refuses what it did, with the same messages.
