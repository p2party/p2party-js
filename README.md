<p align="center"><img src="docs/assets/p2party-cat.svg" width="88" alt=""></p>
<h1 align="center">p2party</h1>
<p align="center">Peer-to-peer room networking and post-quantum cryptography for JavaScript.</p>
<p align="center"><a href="packages/crypto">Cryptography</a> · <a href="packages/session">Sessions</a> · <a href="packages/rooms">Rooms</a> · <a href="docs/protocol-v4-security.md">Security model</a></p>

Build a peer-to-peer room in which browsers admit members, send encrypted messages and transfer files over WebRTC. A signaling operator can introduce two browsers. The browsers keep the member list and the keys. A coordinator can forward encrypted traffic when two members have no direct link.

The same libraries work below the room layer. A Matrix client extension can use a separate peer data channel. A radio gateway can use a KEM without adopting a 65 KB WebRTC frame. A backup tool can encrypt an archive without creating a room. [Choose a layer for your transport](docs/transport-adapters.md)

## Install

```sh
npm install @p2party/rooms
```

The [two-browser example](https://p2party.com/developers/#send-a-message-between-two-browsers) is a complete HTML page. Create a room in one window and enter its words and PIN in the other. Each peer sends “hello” when the other arrives.

To try the encryption protocol on one machine, run the [standalone example](examples/standalone-e2ee.ts) with Node 26. It authenticates two peers over in-memory queues, exchanges encrypted messages, saves a session and restores it.

```sh
npm install @p2party/session @p2party/crypto
curl -fsSLo standalone-e2ee.ts https://raw.githubusercontent.com/p2party/p2party-js/session-v0.1.0/examples/standalone-e2ee.ts
node standalone-e2ee.ts
```

## How peers form a room

1. **Meet.** A founder calls `createDynamicGroup`. A guest can open a private link (`joinByLink`), enter room words and a PIN (`enterThroughDoor`), or exchange signed invitation and reply objects through an application they already trust.
2. **Connect.** The browsers negotiate a WebRTC data channel. ICE selects the path. STUN can discover a public address, and an eligible connection can use TURN when a direct path fails. Each direct peer learns its counterpart’s network address.
3. **Admit and send.** Members certify the roster. Once the room reports `canSend`, an application calls `send` for text or `sendFile` for a file. Each recipient gets its own encrypted envelope. A coordinator can forward one without reading it as a forwarding peer.
4. **Return.** A browser can save a protected seat with `GroupReload` and rejoin after a reload. Online members can elect a successor when the coordinator disappears. A new arrival needs a reachable member.

[Connect two browsers with your own invitation carrier](packages/rooms#connect-two-browsers-with-your-own-invitation-carrier) · [Signaling, relay policy and failure recovery](docs/room-api.md)

## Offensive cryptography and traffic analysis

What can an observer infer from the shape of an encrypted exchange? A short message and a longer message that fit one session cell each produce a **65,490-byte frame**. Random padding fills unused payload space. The recipient checks the authenticated Merkle root and recovers the original bytes. Frame count, timing, endpoint addresses and the existence of a transfer still carry information. Idle peer-hosted rooms do not send a constant stream of cover traffic.

At introduction time, the rendezvous protocol has a different mechanism: a delivery profile sets the size and schedule of public store reads. A relay or shared store operator can still compare connection times and volumes. The package guides show the cost of each choice. [Inspect padded frames](packages/session#see-what-padding-hides) · [Introduction traffic and bandwidth](packages/rendezvous#scheduled-reads-and-their-cost) · [Security model](docs/protocol-v4-security.md)

## Measured performance

| Task                                                     |      Measurement | Setting                                      |
| -------------------------------------------------------- | ---------------: | -------------------------------------------- |
| Admit a second member by exchanging invitation and reply |         170.9 ms | Two fresh Chromium contexts, loopback WebRTC |
| Deliver the first short text after admission             |           192 ms | Same room, sender call to recipient callback |
| Send and verify a 1 MiB file after the first text        |          92.8 ms | Same room, receipt checked by SHA-512        |
| Authenticate two session endpoints                       |          5.44 ms | Node 26, in-memory transport                 |
| ML-KEM-768 encapsulation / decapsulation                 | 0.173 / 0.201 ms | Node 26, warm WASM                           |

Medians on one Apple M2 Max, 7 December 2026. The room rows cover ten trials and exclude starting the browsers. For comparison, a 6 December production run on the preceding SDK measured link joins at 5.4–7.0 s on an iPhone using mobile data. [Samples, percentiles and commands](docs/benchmarks.md) · [Production phone measurements](https://p2party.com/blog/what-one-computer-could-not-show-us/)

## Use ML-KEM in a standalone application

```sh
npm install @p2party/crypto
```

This example runs in a local Node 26 process. The recipient generates a key pair, and a sender uses its public key to establish shared key material. Only the public key and the encapsulation ciphertext would cross the network.

```js
import {
  bytesEqual,
  createMlKemBackend,
  getMlKemSuite,
  wasmLoader,
} from "@p2party/crypto";

const wasm = await wasmLoader(
  new WebAssembly.Memory({ initial: 32, maximum: 32 }),
);
const kem = createMlKemBackend(wasm, getMlKemSuite(768));
const key = await kem.generateKeyPair();
let sender, receiver;
try {
  sender = await kem.encapsulate(key.publicKey);
  receiver = await kem.decapsulate(sender.ciphertext, key.secretKey);
  console.log(bytesEqual(sender.sharedSecret, receiver.sharedSecret)); // true
} finally {
  receiver?.destroy();
  sender?.destroy();
  key.destroy();
}
```

The [crypto guide](packages/crypto) runs the same exchange with HQC-5 and the ML-KEM-768/X25519 hybrid, then seals and opens an HPKE payload. A production integration needs a trusted recipient key and a protocol that specifies how to use the established secret.

## Packages

| Package                           | Use it to                                                                 |
| --------------------------------- | ------------------------------------------------------------------------- |
| [rooms](packages/rooms)           | Create a room, admit members, send messages and transfer files.           |
| [session](packages/session)       | Authenticate two peers and encrypt messages over your own transport.      |
| [crypto](packages/crypto)         | Sign, verify and use the SDK’s classical and post-quantum primitives.     |
| [protocol](packages/protocol)     | Read the wire format and validate signed operator descriptors.            |
| [net](packages/net)               | Find operators, request relay grants and inspect WebRTC connections.      |
| [rendezvous](packages/rendezvous) | Experiment with introductions through a pair of stores.                   |
| [wallet](packages/wallet)         | Restore a testnet wallet, check its balance and prepare payment requests. |

The browser packages ship ES modules and TypeScript declarations. The six communication packages also publish versioned modules on the CDN. The wallet ships JavaScript source and declarations through npm.

<details>
<summary>Browser example without a bundler</summary>

Serve this HTML from localhost or HTTPS. It reads the identity status in this browser.

```html
<!doctype html>
<meta charset="utf-8" />
<title>p2party in one file</title>

<script type="importmap">
  {
    "imports": {
      "@p2party/session/identity": "https://cdn.p2party.com/session@0.1.0/identity.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.3/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.3/protocol.mjs"
    }
  }
</script>

<script type="module">
  import { getIdentityBackupStatus } from "@p2party/session/identity";

  const { publicKey, derivation } = await getIdentityBackupStatus();
  document.body.textContent = publicKey
    ? `This browser keeps ${publicKey} (${derivation ?? "no backup"}).`
    : "This browser keeps no p2party identity.";
</script>
```

</details>

## Security

The session combines X25519 and ML-KEM in its handshake and uses a Double Ratchet for subsequent traffic. Peer authentication depends on the identity key the application accepts. Room members can see each other's network addresses. The protocol is a research construction and has yet to receive an independent security audit. [Security model](docs/protocol-v4-security.md) · [Wire format](docs/wire-format.md) · [Report a vulnerability](SECURITY.md)

## Documentation

- [Build a room](docs/room-api.md) or [connect your own transport](docs/session-api.md).
- [Back up an identity and host the WebAssembly yourself](docs/getting-started.md).
- [Build from source](CONTRIBUTING.md#building-from-source) and [verify a release](docs/releasing.md).

[Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Apache 2.0](LICENSE.md) · [Cryptographic references](docs/references.md)
