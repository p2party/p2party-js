# Changelog

All notable changes to `@p2party/net` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.2]

- Use Crypto 0.1.5 for directory verification.

## [0.1.1]

- Verify signed server directories with the existing SDK cryptography on browsers without native Ed25519. Add renewable relay leases for volunteer connections.

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/net`, is this package's version.
- ES modules, also to TypeScript: every declaration file is an `.d.mts`, whose relative imports name `.mjs` files, so TypeScript reads each as an ES module. It type-checks the package with `skipLibCheck` off under `bundler`, `preserve`, `node16`, `node18`, `node20` and `nodenext` module settings, and refuses `import net from "@p2party/net"`, as Node does. No entry has a default export; import its names.
- The network clients of the `p2party` SDK, released on their own: the signed directory, relay grants, admission work and the observation of ICE connections. In `p2party` 0.24.1 they were exported by `p2party/session`.
