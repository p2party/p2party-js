# Changelog

All notable changes to `@p2party/crypto` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/crypto`, is this package's version.
- ES modules, also to TypeScript: each entry's `types` is an `.d.mts` file, so under NodeNext resolution TypeScript refuses `import crypto from "@p2party/crypto"`, as Node does. No entry has a default export; import its names.
- The cryptographic module of the `p2party` SDK, released on its own: the WebAssembly build with its loader, its source pins and provenance, and the primitives over it. The WebAssembly is the same file as in `p2party` 0.24.1, byte for byte.
- `./libcrypto.wasm` and `./libcrypto.provenance.json` were `p2party/libcrypto.wasm` and `p2party/libcrypto.provenance.json`.
- The BIP-39 English wordlist is `ENGLISH_WORDLIST` of the main entry. No `wordlist.json` ships beside it: the list is in the package once.
- The loader's default address is now `https://cdn.p2party.com/crypto@<version>/libcrypto.wasm`.
- One of each byte helper for every package: `joinBytes(...parts)` joins byte arrays and refuses a part that is not one; `bytesEqual(left, right)` compares in a time that depends on the length only. The SDK's own hex and base64 helpers are gone: hex and base64 are the platform's (`toHex`, `Uint8Array.fromHex`, `toBase64`, `Uint8Array.fromBase64`), which Node 26, Bun and current browsers (Chrome 140, Firefox 133, Safari 18.2 or later) have. `tests/byteEncodings.test.ts` holds the new code to vectors recorded from the old.
