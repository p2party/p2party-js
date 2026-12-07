<p align="center"><img src="docs/assets/p2party-cat.svg" width="88" alt=""></p>
<h1 align="center">p2party</h1>
<p align="center">End-to-end encrypted rooms for the browser.</p>
<p align="center"><a href="https://p2party.com/">Open a room</a> · <a href="https://p2party.com/developers/">Developer guide</a> · <a href="docs/protocol-v4-security.md">Security model</a></p>

Two browsers can meet through an invitation link or a pair of words and a PIN. The members keep the room's roster, send text and files over WebRTC, and encrypt each message separately for each recipient. The same session protocol can run over a transport you supply in Node or Bun.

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
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.2/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.2/protocol.mjs"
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
