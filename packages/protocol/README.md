# @p2party/protocol

The wire format shared by p2party peers and operators. Use it in a transport adapter or a directory reader to interpret frames, addresses and signed descriptors. The package performs no network I/O.

```sh
npm install @p2party/protocol
```

## Inspect a frame

```js
import { PROTOCOL_VERSION, WIRE_CHUNK_FRAME_LEN } from "@p2party/protocol";

console.log(PROTOCOL_VERSION); // 4
console.log(WIRE_CHUNK_FRAME_LEN); // 65490
```

A transport delivers each complete frame to the session. A matching length alone does not authenticate the bytes. The session verifies the encrypted record.

`readServerDescriptor` checks a signed descriptor against its expected origin. `canonicalIp` normalizes address literals, including IPv4-mapped IPv6 addresses. Both can run on data you already hold.

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.2/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as protocol from "@p2party/protocol";
</script>
```

</details>

[Wire format](https://github.com/p2party/p2party-js/blob/master/docs/wire-format.md) · [Descriptor format](https://github.com/p2party/p2party-js/blob/master/packages/protocol/src/serverDescriptor.ts) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/protocol/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
