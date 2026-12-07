# @p2party/crypto

Post-quantum key encapsulation, signatures and authenticated encryption for JavaScript. Use ML-KEM on its own, combine it with X25519, or evaluate HQC-5 using the same byte-oriented interface. The package runs independently of messaging, networking and browser storage.

```sh
npm install @p2party/crypto
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/crypto/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/crypto/src)

## Exchange a post-quantum secret

A backup service, device provisioning tool or file-encryption application can use a key encapsulation mechanism (KEM) to establish key material for one recipient. The recipient distributes its **public key**. The sender encapsulates to that key and sends the **ciphertext**. Each side now holds a 32-byte secret. Authenticate the recipient's public key through your application's trust mechanism, then use a protocol-defined KDF and authenticated cipher for application data. A successful decapsulation alone does not establish the sender's identity.

This complete ES module runs locally with Node 26. It performs all three exchanges and prints only whether the two secrets agree. A browser bundler can use the same imports.

```js
import {
  acquireMessageHqc,
  bytesEqual,
  createMlKemBackend,
  createMlKem768X25519Backend,
  getMlKemSuite,
  wasmLoader,
} from "@p2party/crypto";

const wasm = await wasmLoader(
  new WebAssembly.Memory({ initial: 32, maximum: 32 }),
);

async function exchange(kem) {
  const recipient = await kem.generateKeyPair();
  let sent, received;
  try {
    sent = await kem.encapsulate(recipient.publicKey);
    received = await kem.decapsulate(sent.ciphertext, recipient.secretKey);
    return bytesEqual(sent.sharedSecret, received.sharedSecret);
  } finally {
    received?.destroy();
    sent?.destroy();
    recipient.destroy();
  }
}

const mlkem = createMlKemBackend(wasm, getMlKemSuite(768));
console.log("ML-KEM-768", await exchange(mlkem)); // true

const hybrid = createMlKem768X25519Backend(wasm);
console.log("ML-KEM-768 + X25519", await exchange(hybrid)); // true

const hqc = await acquireMessageHqc(wasm);
try {
  console.log("HQC-5", await exchange(hqc.backend)); // true
} finally {
  hqc.release();
}
```

| Backend             | Public key | Secret key representation | Ciphertext |
| ------------------- | ---------: | ------------------------: | ---------: |
| ML-KEM-512          |      800 B |                   1,632 B |      768 B |
| ML-KEM-768          |    1,184 B |                   2,400 B |    1,088 B |
| ML-KEM-1024         |    1,568 B |                   3,168 B |    1,568 B |
| ML-KEM-768 + X25519 |    1,216 B |                 32 B seed |    1,120 B |
| HQC-5 v5.1.0        |    7,237 B |                 32 B seed |   14,421 B |

`getMlKemSuite(512 | 768 | 1024)` returns the descriptor accepted by `createMlKemBackend`. Read `kem.suite` for the sizes used by that implementation. The hybrid follows `draft-irtf-cfrg-concrete-hybrid-kems-04`. The HQC backend implements the version in the table. Include the algorithm and version in any persistent format or negotiation. `destroy()` wipes the secret buffers owned by its handle. Copies made by your application have their own lifetime. [ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final) · [Hybrid suite definition](https://github.com/p2party/p2party-js/blob/master/packages/crypto/src/hybridKemSuite.ts)

### KEM operation timings

| Warm WASM on Node 26 | Generate keys | Encapsulate | Decapsulate |
| -------------------- | ------------: | ----------: | ----------: |
| ML-KEM-768           |      0.150 ms |    0.173 ms |    0.201 ms |
| ML-KEM-768 + X25519  |      0.322 ms |    0.516 ms |    0.680 ms |
| HQC-5                |      2.304 ms |    4.403 ms |    9.313 ms |

Medians from 50 operations per column on one Apple M2 Max. The runner checks recovered secrets and releases handles outside the timer. These timings exclude the network and WASM startup. [Timings and reproduction steps](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md)

In a peer-to-peer room the endpoint uses fresh X25519, ML-KEM-1024 and HQC-5 prekeys for each recipient’s envelope. A coordinator can forward an envelope it cannot open. A standalone KEM call provides key material. The session and room layers add identities, authenticated framing and padding. For a LoRa gateway, the public-key and ciphertext sizes above often matter more than local CPU time. [Peer-to-peer rooms](https://github.com/p2party/p2party-js/blob/master/packages/rooms/README.md#how-peers-connect) · [Matrix and LoRa adapter design](https://github.com/p2party/p2party-js/blob/master/docs/transport-adapters.md)

## Encrypt a payload for a recipient

For applications using this package's hybrid **HPKE PSK profile**, the sender and recipient already share a 32-byte PSK, its 32-byte identifier, and the same application context. The sender also has an authenticated copy of the recipient’s public key. Send the encapsulated key and the sealed bytes over your transport. Keep the PSK and the recipient's secret key private. This profile fixes the KEM, HKDF-SHA-512 and ChaCha20-Poly1305 suite IDs. Interoperating implementations must agree on those IDs and draft versions.

```js
import {
  createMlKem768X25519Backend,
  randomBytes,
  setupHpkePskRecipient,
  setupHpkePskSender,
  wasmLoader,
} from "@p2party/crypto";

const module = await wasmLoader(
  new WebAssembly.Memory({ initial: 32, maximum: 32 }),
);
const recipient = await createMlKem768X25519Backend(module).generateKeyPair();
const text = new TextEncoder();
const shared = {
  module,
  info: text.encode("backup envelope v1"),
  psk: randomBytes(32),
  pskId: randomBytes(32),
}; // provision both peers in this demo
const aad = text.encode("manifest 42");
let sender, receiver;
try {
  sender = await setupHpkePskSender({
    ...shared,
    recipientPublicKey: recipient.publicKey,
  });
  const packet = sender.context.seal(aad, text.encode("archive ready"));
  receiver = await setupHpkePskRecipient({
    ...shared,
    encapsulatedKey: sender.encapsulatedKey,
    recipientSecretKey: recipient.secretKey,
  });
  const opened = receiver.open(aad, packet);
  if (opened === null) throw new Error("Envelope authentication failed");
  console.log(new TextDecoder().decode(opened)); // archive ready
} finally {
  receiver?.destroy();
  sender?.context.destroy();
  recipient.destroy();
  shared.psk.fill(0);
}
```

The contexts maintain sequence numbers. Deliver records in order, and use the same associated data at both ends. `open` returns `null` on authentication failure. [Suite IDs and profile revisions](https://github.com/p2party/p2party-js/blob/master/packages/crypto/src/hpkeSuite.ts)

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

## Other primitives

| Task                             | Public methods                                                                                                                                                                                    |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Derive and check signing keys    | `keyPairFromSeed`, `newKeyPair`, `sign`, `verify`                                                                                                                                                 |
| Use an X25519 key agreement      | `newX25519KeyPair`, `x25519PublicFromSecret`, `x25519Dh`                                                                                                                                          |
| Authenticate a password exchange | `deriveGenerator`, `cpaceStart`, `cpaceFinish` implement the CPace steps. Both peers must bind the exchange to the intended channel.                                                              |
| Encrypt with a symmetric key     | `xchacha20Poly1305Seal` and `xchacha20Poly1305Open` use a 32-byte key, a 24-byte nonce and associated data. Use a fresh nonce for every encryption under the same key.                            |
| Hash or derive keys              | `sha512`, `hmacSha512`, `hkdfSha512Extract` and `hkdfSha512Expand` use Web Crypto. `Sha512Stream` and `hashFileStreaming` support incremental input.                                              |
| Check chunks or recover keys     | `getMerkleRoot`, `getMerkleProof`, `generateMnemonic`, `validateMnemonicPhrase` and `keyPairFromMnemonic`. The recovery phrase format uses the BIP-39 word list with p2party-specific derivation. |

## Loading WebAssembly

In Node and Bun the loader reads the installed file. In a browser it fetches it from the CDN and checks its SHA-512 digest. Call `setWasmSourceUrl(url)` before the first operation to serve your own copy.

<details>
<summary>WASM URL and integrity</summary>

`https://cdn.p2party.com/crypto@0.1.3/libcrypto.wasm`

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
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.3/crypto.mjs",
      "@p2party/crypto/libcrypto.provenance.json": "https://cdn.p2party.com/crypto@0.1.3/libcrypto.provenance.json"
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
