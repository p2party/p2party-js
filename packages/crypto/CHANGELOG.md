# Changelog

All notable changes to `@p2party/crypto` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.5]

- Use libsodium 1.0.23. Check fixed-size inputs before entering WASM, handle empty messages and release temporary buffers even if native verification throws.

## [0.1.4]

Keep benchmark results in the linked measurement report.

## [0.1.3]

Document KEM timings and how room envelopes use the primitives.

## [0.1.2]

Rewrite the package guide around a working example and its public API.

## [0.1.1]

First publication. The release tests now run independently of tags on the source repository.

## [0.1.0]

The first release as a package of its own.

- `VERSION`, exported by the main entry `@p2party/crypto`, is this package's version.
- ES modules, also to TypeScript: every declaration file is an `.d.mts`, whose relative imports name `.mjs` files, so TypeScript reads each as an ES module. It type-checks the package with `skipLibCheck` off under `bundler`, `preserve`, `node16`, `node18`, `node20` and `nodenext` module settings, and refuses `import crypto from "@p2party/crypto"`, as Node does. No entry has a default export; import its names.
- The cryptographic module of the `p2party` SDK, released on its own: the WebAssembly build with its loader, its source pins and provenance, and the primitives over it. The WebAssembly is the same file as in `p2party` 0.24.1, byte for byte.
- `./libcrypto.wasm` and `./libcrypto.provenance.json` were `p2party/libcrypto.wasm` and `p2party/libcrypto.provenance.json`.
- The BIP-39 English wordlist is `ENGLISH_WORDLIST` of the main entry. No `wordlist.json` ships beside it: the list is in the package once.
- The loader's default address is now `https://cdn.p2party.com/crypto@<version>/libcrypto.wasm`.
- One of each byte helper for every package: `joinBytes(...parts)` joins byte arrays and refuses a part that is not one; `bytesEqual(left, right)` compares in a time that depends on the length only. The SDK's own hex and base64 helpers are gone: hex and base64 are the platform's (`toHex`, `Uint8Array.fromHex`, `toBase64`, `Uint8Array.fromBase64`), which Node 26, Bun and current browsers (Chrome 140, Firefox 133, Safari 18.2 or later) have. `tests/byteEncodings.test.ts` holds the new code to vectors recorded from the old.
- `sha512(bytes)` is the one SHA-512 digest of every package that uses this one: the session, the network clients, the rendezvous and the rooms no longer call WebCrypto's digest themselves. It hashes a snapshot of the view it is given, so a view into WebAssembly memory, or a buffer the caller changes before it settles, hashes as the bytes were, and without WebCrypto it fails with `Web Crypto SHA-512 is unavailable`. `hashMerkleLeaf` no longer needs a `window`: it ran only in a page.
- `ByteWriter` and `ByteReader` are the one big-endian writer and reader of byte encodings, for the rendezvous schema and the session's checkpoints. Both hold copies and wipe them; what either refuses (a value outside its width, more than the writer's maximum, a read past the end) goes to the caller's `fail`, which throws the caller's error. `randomBytes(length)` fills any length, 65,536 bytes at a time; the Merkle proof's random padding uses it too.
