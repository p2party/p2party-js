# @p2party/crypto

The cryptographic module of p2party: libsodium, mlkem-native and HQC compiled to one WebAssembly file, the loader that checks it against a pinned SHA-512, and the primitives the other packages build on. Ed25519 and X25519, CPace, ML-KEM-512/768/1024, HQC-5, the hybrid KEMs, HPKE, ChaCha20-Poly1305 and XChaCha20-Poly1305, SHA-512 and HKDF through Web Crypto, Merkle trees over file chunks, and recovery phrases from the BIP-39 English wordlist stretched with Argon2id.

The C sources, the libsodium submodule, the build, its source pins and its provenance live here, so one package attests the WebAssembly every other package runs.

Version 0.1.0. [Changelog](CHANGELOG.md) · [References](../../docs/references.md) · [Building from source](../../CONTRIBUTING.md#building-from-source)

## Entries

| Import                                      | What it holds                                                                                                                                                            |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@p2party/crypto`                           | The primitives and the loader: `libcrypto`, `setWasmSourceUrl`, `newKeyPair`, `sha512`, `generateMnemonic` and the rest; `joinBytes` and the constant-time `bytesEqual`. |
| `@p2party/crypto/libcrypto.wasm`            | The WebAssembly file, for an application that hands its bytes to the loader.                                                                                             |
| `@p2party/crypto/libcrypto.provenance.json` | What the WebAssembly was built from: every source pin, the toolchain and its SHA-512.                                                                                    |
| `@p2party/crypto/wordlist.json`             | The BIP-39 English wordlist.                                                                                                                                             |

It uses no other `@p2party` package. Hex and base64 are the platform's own (`toHex`, `Uint8Array.fromHex`, `toBase64`, `Uint8Array.fromBase64`), in Node 26, Bun and current browsers (Chrome 140, Firefox 133 and Safari 18.2 or later); the package carries no codec of its own.

## Install

Every `@p2party` package is the tarball of its GitHub release, named by its URL. npm 12 installs a package from a URL only when `allow-remote` lets it. Set, in the application's `.npmrc`:

```ini
allow-remote=root
```

With `root`, npm installs a URL only when the application's own `package.json` lists it, so list every `@p2party` package the application receives, the ones this package uses as well:

```json
{
  "dependencies": {
    "@p2party/crypto": "https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.0/p2party-crypto-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-crypto-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/crypto@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.0/crypto.mjs",
      "@p2party/crypto/libcrypto.provenance.json": "https://cdn.p2party.com/crypto@0.1.0/libcrypto.provenance.json",
      "@p2party/crypto/wordlist.json": "https://cdn.p2party.com/crypto@0.1.0/wordlist.json"
    }
  }
</script>
<script type="module">
  import * as crypto from "@p2party/crypto";
  import wordlist from "@p2party/crypto/wordlist.json" with { type: "json" };
  import provenance from "@p2party/crypto/libcrypto.provenance.json" with { type: "json" };
</script>
```

### The WebAssembly

The loader fetches `https://cdn.p2party.com/crypto@0.1.0/libcrypto.wasm` and refuses any bytes whose SHA-512 is not the one it pins:

```text
sha512-eS7LTwd7DqHT7EKmkHMrMlYw13U2ul8kC+MsMHa71QzRIrspKBvE0XE1PnsMvx0zWMu8ESxT6hZYZv1IOBPSIQ==
```

In Node and Bun it reads the file beside the package instead and opens no connection. To serve the file yourself, call `setWasmSourceUrl(url)` before the first operation, or pass the bytes as `wasmBinary`; the same digest is checked. `npm run release:pack` writes this URL and digest here for each release.

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md). Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
