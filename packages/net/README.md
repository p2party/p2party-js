# @p2party/net

Network clients for p2party. Discover signed operator services, obtain a relay grant or observe the route WebRTC selected for a connection.

```sh
npm install @p2party/net
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/net/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/net/src)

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

## Inspect a peer-to-peer route

A room first needs a way for browsers to exchange WebRTC offers and answers. ICE then chooses which pair of candidates to use. STUN helps a browser learn its reachable address. TURN forwards packets when the connection policy allows a relay. A non-room WebRTC application can inspect its own established connection with the same helper.

```js
import { selectedIcePair } from "@p2party/net";

export async function describeRoute(connection) {
  const pair = selectedIcePair(await connection.getStats());
  if (!pair) return "No selected pair reported yet";
  return pair.localType + " → " + pair.remoteType;
}
```

Call this after the connection is established. Either end reporting `relay` identifies a relayed candidate. A `srflx` candidate is an address learned from a STUN server. For enforcing an operator policy, `throughRelay` additionally checks known relay addresses. A room coordinator can forward an encrypted envelope even when its own adjacent WebRTC links are direct. [Peer-to-peer rooms](https://github.com/p2party/p2party-js/blob/master/packages/rooms/README.md#how-peers-connect) · [Matrix and LoRa adapter design](https://github.com/p2party/p2party-js/blob/master/docs/transport-adapters.md)

## Bound a response body

A data client can reuse the streaming byte limit independently of a directory or a WebRTC room. This example works with a fetched response or one constructed in memory.

```js
import { readBoundedBody } from "@p2party/net";

const response = new Response("sensor reading");
const bytes = await readBoundedBody(response, 4096);
console.log(new TextDecoder().decode(bytes)); // sensor reading
```

`readBoundedBody` checks the decoded bytes as they arrive, including when a server omits `Content-Length`. Handle a rejected promise when the response exceeds the limit.

| WebRTC task                       | Methods and result                                                                                                                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| Track an existing connection      | `observeIceConnection(pc, observe, signal)` reports candidate counts and selected types. Abort the signal when monitoring ends.                      |
| Inspect a stats report            | `selectedIcePair(stats)` returns the selected pair when available. `throughRelay(stats, relayAddresses)` evaluates it against known relay addresses. |
| Bind a handshake to a certificate | `parseFingerprintFromSdp(sdp)` returns the 32-byte SHA-256 DTLS fingerprint or throws for a missing or malformed value.                              |
| Use a compatible operator         | `loadDirectory`, `pickForRoom`, `solveAdmissionWork` and the relay issuers implement the operator protocol.                                          |

Reading a bounded **64 KiB** in-memory response took a median **0.015 ms** (p95 **0.053 ms**) on Node 26 and an Apple M2 Max. This measures the client’s stream and limit checks. Network latency is additional. [Timings and reproduction steps](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md)

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.3/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.3/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as net from "@p2party/net";
</script>
```

</details>

[Directory API](https://github.com/p2party/p2party-js/blob/master/docs/session-api.md#server-directory) · [Network client source](https://github.com/p2party/p2party-js/tree/master/packages/net/src) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/net/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
