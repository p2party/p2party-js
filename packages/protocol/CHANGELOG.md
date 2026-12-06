# Changelog

All notable changes to `@p2party/protocol` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/protocol`, is this package's version.
- ES modules, also to TypeScript: each entry's `types` is an `.d.mts` file, so under NodeNext resolution TypeScript refuses `import protocol from "@p2party/protocol"`, as Node does. No entry has a default export; import its names.
- The wire formats of the `p2party` SDK, released on their own: frame constants, metadata and message types, the signed server descriptor and IP address forms. In `p2party` 0.24.1, `PROTOCOL_VERSION`, `WIRE_CHUNK_FRAME_LEN`, `DOOR_PROTOCOL_VERSION`, `readServerDescriptor`, `relayAddresses` and `canonicalIp` were exported by `p2party/session`.
- `fromBase64Url(value)` is the one strict base64url reader: unpadded, URL alphabet, and only the canonical spelling (no stray bits, padding or whitespace), or a `SyntaxError`. `BASE64URL` is the options that make `toBase64` write it. The door, the invitations, the lookup policy and the signed server descriptor read through it; a descriptor field reads as it did with its own `atob` decoder.
