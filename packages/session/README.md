# @p2party/session

An authenticated, encrypted channel between two peers. Give it a reliable, ordered transport and the identity key you trust for the other end. It runs in a browser, Node or Bun.

```sh
npm install @p2party/session
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/session/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/session/src)

## Encrypt a message over your own transport

A desk application can run the same session over a socket, a native bridge or an in-process queue. Supply two operations for the handshake: `send(bytes)` sends one complete record and `recv()` resolves with the next. After the handshake you control how to carry the encrypted envelopes. Each contains the authenticated root and an ordered array of frames.

The following adapter runs on one endpoint. Its peer runs the same code with the opposite role and with the local and remote channel fingerprints exchanged. Supply the verified peer identity and genuine transport bindings. The [runnable two-endpoint program](https://github.com/p2party/p2party-js/blob/master/examples/standalone-e2ee.ts) shows both ends and tests recovery.

```js
import { createSession } from "@p2party/session";

export async function connectPeer(role, identity, peerKey, channel, transport) {
  return createSession({
    role,
    identity,
    peerIdentityEd25519PublicKey: peerKey,
    channel,
    transport,
    mode: "nopin",
    pqMode: "hybrid-mlkem768",
  });
}

export async function sendText(session, text, deliverEnvelope) {
  const envelope = await session.encrypt(new TextEncoder().encode(text));
  await deliverEnvelope(envelope);
}

export async function receiveText(session, envelope) {
  return new TextDecoder().decode(await session.decrypt(envelope));
}
```

| Operation                                                | Integrator’s contract                                                                                                       |
| -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `generateSessionIdentity`, `generateSessionAgreementKey` | Create local identity or agreement material. The application stores it and decides how to trust a peer.                     |
| `createSession`                                          | Choose the role, authentication mode, ML-KEM suite and channel binding. Both endpoints must agree.                          |
| `encrypt`, `decrypt`                                     | Carry a complete envelope. A repeated authenticated delivery can raise `SessionReplayError`.                                |
| `serialize`, `restoreSession`                            | Protect the plaintext snapshot at rest and against rollback. Restore before resuming the channel.                           |
| `prepareHealing`, `acceptControlFrame`, `pendingControl` | Persist the updated session before dispatching its next control frame. Retransmit the pending frame after a dropped flight. |
| `createFileCodec`, `createConfirmedMessageChannel`       | Encode files or run confirmed per-recipient messages over an established link.                                              |
| `destroy`                                                | Release session secrets when the channel closes.                                                                            |

## See what padding hides

A session fills the unused part of each payload cell with random bytes before encryption. A plugin that already has an authenticated session can inspect exactly what it must deliver. The envelope carries a 64-byte Merkle root separately from its frames.

```js
import { SESSION_CELL_PLAINTEXT_BYTES } from "@p2party/session";

export async function inspectCells(session) {
  for (const size of [1, 1024, SESSION_CELL_PLAINTEXT_BYTES + 1]) {
    const envelope = await session.encrypt(new Uint8Array(size));
    console.log(
      size,
      envelope.root.byteLength,
      envelope.frames.map((f) => f.byteLength),
    );
    // Deliver this entire envelope in order to the peer in a live session.
  }
}
```

The first two payloads each produce one 65,490-byte frame. Crossing the cell boundary produces two. A passive observer can still count frames and measure bursts. The session API fixes the geometry and does not schedule idle cover. A browser room uses a session per hop and adds recipient-specific room envelopes above it. A Matrix extension or radio adapter must still carry the frames reliably and bind the two endpoints to trusted identities. [Matrix and LoRa adapter design](https://github.com/p2party/p2party-js/blob/master/docs/transport-adapters.md)

On an Apple M2 Max, Node 26 took a median **5.44 ms** for the authenticated two-endpoint handshake over memory queues and **1.85 ms** to encrypt and decrypt 1 KiB on an established session. No network round trips were timed. [Timings and reproduction steps](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md)

## Create a local identity

```js
import { generateSessionIdentity } from "@p2party/session";

const identity = await generateSessionIdentity();
console.log(identity.ed25519PublicKey.toHex());
```

Share the public key through a channel your peer trusts. The [complete two-peer example](https://github.com/p2party/p2party-js/blob/master/examples/standalone-e2ee.ts) connects Alice and Bob, exchanges messages and resumes from a saved session. It runs locally with Node 26.

| Entry                               | Purpose                                                           |
| ----------------------------------- | ----------------------------------------------------------------- |
| `@p2party/session`                  | Create or restore a session and exchange encrypted frames.        |
| `@p2party/session/identity`         | Keep a browser identity in IndexedDB or recover it from a phrase. |
| `@p2party/session/contact-verifier` | Verify a contact signature independently of a session.            |

A caller must protect serialized session state, and persist the updated state before sending a healing control frame. The transport and recovery contracts are documented in the session API.

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/session/identity": "https://cdn.p2party.com/session@0.1.0/identity.mjs",
      "@p2party/session/contact-verifier": "https://cdn.p2party.com/session@0.1.0/contact-verifier.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.3/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.3/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as session from "@p2party/session";
  import * as identity from "@p2party/session/identity";
  import * as contactVerifier from "@p2party/session/contact-verifier";
</script>
```

</details>

[Session API](https://github.com/p2party/p2party-js/blob/master/docs/session-api.md) · [Security model](https://github.com/p2party/p2party-js/blob/master/docs/protocol-v4-security.md) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/session/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md) · [Third-party notices](https://github.com/p2party/p2party-js/blob/master/packages/session/THIRD_PARTY_NOTICES.md)
