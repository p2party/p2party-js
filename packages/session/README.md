# @p2party/session

An authenticated, encrypted channel between two peers. Give it a reliable, ordered transport and the identity key you trust for the other end. It runs in a browser, Node or Bun.

```sh
npm install @p2party/session
```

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
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.2/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.2/protocol.mjs"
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
