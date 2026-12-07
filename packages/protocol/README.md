# @p2party/protocol

The wire format shared by p2party peers and operators. Use it in a transport adapter or a directory reader to interpret frames, addresses and signed descriptors. The package performs no network I/O.

```sh
npm install @p2party/protocol
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/protocol/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/protocol/src)

## Inspect a frame

```js
import { PROTOCOL_VERSION, WIRE_CHUNK_FRAME_LEN } from "@p2party/protocol";

console.log(PROTOCOL_VERSION); // 4
console.log(WIRE_CHUNK_FRAME_LEN); // 65490
```

A transport delivers each complete frame to the session. A matching length alone does not authenticate the bytes. The session verifies the encrypted record.

`readServerDescriptor` checks a signed descriptor against its expected origin. `canonicalIp` normalizes address literals, including IPv4-mapped IPv6 addresses. Both can run on data you already hold.

## Canonical encodings in a different protocol

An API that signs URLs or serializes binary identifiers may require one accepted spelling for each input. The following example uses the strict base64url reader and address normalization entirely in memory.

```js
import { BASE64URL, canonicalIp, fromBase64Url } from "@p2party/protocol";

const id = new Uint8Array([0xfb, 0xff]);
const field = id.toBase64(BASE64URL); // "-_8"
console.log(fromBase64Url(field).toHex()); // fbff
console.log(canonicalIp("::ffff:192.0.2.1")); // 192.0.2.1
```

`fromBase64Url` throws `SyntaxError` for padding, whitespace or noncanonical trailing bits. `canonicalIp` returns `undefined` for a hostname or invalid address. For a service implementing p2party signaling, use `readServerDescriptor` with the expected HTTPS origin, then read the returned roles. Wire constants, frame types and message metadata are specific to the p2party wire format.

## Budget a peer-to-peer frame for another transport

`WIRE_CHUNK_FRAME_LEN` is the complete encrypted v4 data frame size. A Matrix client author can check the encoded cost before choosing a carrier. On a constrained radio, the fragment count below is only a lower bound: replace the example budget with the bytes left after your transport headers.

```js
import { WIRE_CHUNK_FRAME_LEN } from "@p2party/protocol";

const binary = WIRE_CHUNK_FRAME_LEN;
const base64Chars = 4 * Math.ceil(binary / 3);
const radioPayload = 100; // illustrative application bytes per transmission
console.log(binary, base64Chars, Math.ceil(binary / radioPayload));
// 65490, 87320, 655
```

A complete Matrix event has a 65,536-byte limit including its JSON and signatures. One base64-encoded frame exceeds that limit on its own. LoRaWAN payload budgets vary by region and data rate. Fragment headers, acknowledgments, retransmission and the separate Merkle root all add overhead. [Matrix event limits](https://spec.matrix.org/latest/client-server-api/#size-limits) · [LoRaWAN regional parameters](https://resources.lora-alliance.org/technical-specifications/rp002-1-0-5-lorawan-regional-parameters) · [Matrix and LoRa adapter design](https://github.com/p2party/p2party-js/blob/master/docs/transport-adapters.md)

Strictly decoding a 1 KiB base64url field took a median **0.8 µs per operation** in batches of 100 on Node 26, Apple M2 Max. Base64url’s optional `=` suffix and encrypted payload padding are separate mechanisms. [Timings and reproduction steps](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md)

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.3/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as protocol from "@p2party/protocol";
</script>
```

</details>

[Wire format](https://github.com/p2party/p2party-js/blob/master/docs/wire-format.md) · [Descriptor format](https://github.com/p2party/p2party-js/blob/master/packages/protocol/src/serverDescriptor.ts) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/protocol/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
