# @p2party/crypto

Cryptographic primitives for p2party. The package builds libsodium, mlkem-native and HQC into one WebAssembly module and uses Web Crypto for SHA-512 and key derivation.

```sh
npm install @p2party/crypto
```

## Sign and verify

```js
import { newKeyPair, sign, verify } from "@p2party/crypto";

const { publicKey, secretKey } = await newKeyPair();
const message = new TextEncoder().encode("meet at noon");
const signature = await sign(message, secretKey);
secretKey.fill(0);

console.log(await verify(message, signature, publicKey)); // true
```

The example uses Ed25519. The module also exposes X25519, ML-KEM, HQC-5, authenticated encryption and the key derivation used for identity recovery.

## Loading WebAssembly

In Node and Bun the loader reads the installed file. In a browser it fetches it from the CDN and checks its SHA-512 digest. Call `setWasmSourceUrl(url)` before the first operation to serve your own copy.

<details>
<summary>WASM URL and integrity</summary>

`https://cdn.p2party.com/crypto@0.1.2/libcrypto.wasm`

```text
sha512-eS7LTwd7DqHT7EKmkHMrMlYw13U2ul8kC+MsMHa71QzRIrspKBvE0XE1PnsMvx0zWMu8ESxT6hZYZv1IOBPSIQ==
```

</details>

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.2/crypto.mjs",
      "@p2party/crypto/libcrypto.provenance.json": "https://cdn.p2party.com/crypto@0.1.2/libcrypto.provenance.json"
    }
  }
</script>
<script type="module">
  import * as crypto from "@p2party/crypto";
  import provenance from "@p2party/crypto/libcrypto.provenance.json" with { type: "json" };
</script>
```

</details>

[Build and source pins](https://github.com/p2party/p2party-js/tree/master/packages/crypto) · [Cryptographic references](https://github.com/p2party/p2party-js/blob/master/docs/references.md) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/crypto/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md) · [Third-party notices](https://github.com/p2party/p2party-js/blob/master/packages/crypto/THIRD_PARTY_NOTICES.md)
