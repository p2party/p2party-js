# Changelog

All notable changes to `@p2party/net` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/net`, is this package's version.
- ES modules, also to TypeScript: each entry's `types` is an `.d.mts` file, so under NodeNext resolution TypeScript refuses `import net from "@p2party/net"`, as Node does. No entry has a default export; import its names.
- The network clients of the `p2party` SDK, released on their own: the signed directory, relay grants, admission work and the observation of ICE connections. In `p2party` 0.24.1 they were exported by `p2party/session`.
