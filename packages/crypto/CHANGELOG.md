# Changelog

All notable changes to `@p2party/crypto` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/crypto`, is this package's version.
- The cryptographic module of the `p2party` SDK, released on its own: the WebAssembly build with its loader, its source pins and provenance, and the primitives over it. The WebAssembly is the same file as in `p2party` 0.24.1, byte for byte.
- `./libcrypto.wasm` and `./libcrypto.provenance.json` were `p2party/libcrypto.wasm` and `p2party/libcrypto.provenance.json`.
- The loader's default address is now `https://cdn.p2party.com/crypto@<version>/libcrypto.wasm`.
