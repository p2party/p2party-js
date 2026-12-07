# @p2party/net

Network clients for p2party. Discover signed operator services, obtain a relay grant or observe the route WebRTC selected for a connection.

```sh
npm install @p2party/net
```

## Read an operator’s directory entry

```js
import { loadDirectory } from "@p2party/net";

const operators = await loadDirectory(["https://signaling.p2party.com"]);
for (const { origin, roles } of operators) {
  console.log(origin, Object.keys(roles));
}
```

This contacts the listed origin. Only descriptors that pass verification are returned. An unreachable origin can yield an empty result. The client leaves it to the application to decide whether to contact another operator named in a descriptor.

Use `pickForRoom` to choose among entries, `createSeatRelayIssuer` to obtain and return a grant through an introduction store and `observeIceConnection` to inspect an established link.

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.2/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.2/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as net from "@p2party/net";
</script>
```

</details>

[Directory API](https://github.com/p2party/p2party-js/blob/master/docs/session-api.md#server-directory) · [Network client source](https://github.com/p2party/p2party-js/tree/master/packages/net/src) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/net/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
