# @p2party/rendezvous

An experimental introduction protocol for two browsers. Peers use a pair of stores to exchange the records that let them find one another. The package includes the client, the store wire format and the delivery profiles.

```sh
npm install @p2party/rendezvous
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/rendezvous/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/rendezvous/src)

## Estimate a scan

```js
import {
  publicScanBytesPerStore,
  selectPrototypeDeliveryProfile,
} from "@p2party/rendezvous";

const profile = selectPrototypeDeliveryProfile("experimental-compact-v1");
console.log(publicScanBytesPerStore(profile)); // bytes read from one store
```

A profile fixes the size and schedule of public reads. The byte count above comes from the format. Latency and traffic observed in an actual introduction depend on the network and on both peers' timing.

The privacy analysis depends on who runs the stores, which endpoints they can observe and whether their observations can be combined. The browser trial and measurements document those assumptions.

## Run an introduction in your application

A co-editing tool can use the introduction to bring two known contacts together before document synchronization begins. Both endpoints need a 32-byte capability exchanged privately, compatible stores and a WebRTC environment. Supply a local identity and the pinned peer key through `contact` when selecting a particular contact. The two endpoints must use the same delivery profile.

```js
import { runBlindRendezvousPrototype } from "@p2party/rendezvous";

export async function introduce(options, ready) {
  const run = await runBlindRendezvousPrototype(options);
  try {
    await run.waitForPhase("handoff", 60000);
    await ready(run); // sendMessage(bytes, timeoutMs) or recvMessage(timeoutMs)
  } finally {
    await run.stop();
  }
}
```

Provide `capability`, `storeOrigins`, `wasmBinary`, `rtcConfig` and an `onEvent` callback in `options`. `requireTwoStores` requires two independently keyed stores before presence is published. A different key alone does not establish that the stores have different administrators. [End-to-end browser example](https://github.com/p2party/p2party-js/tree/master/examples/browser-rendezvous)

## Scheduled reads and their cost

A discovery profile fixes when each browser reads public store windows and how much it reads. Padded records and scheduled reads make the requested item less obvious to an individual store. They use bandwidth even when a window contains nothing for the caller. A shared administrator can still compare both stores’ observations. After the WebRTC handoff, the peer connection has its own traffic pattern.

In six paired trials in foreground Chromium on an Apple M2 Max, the two-second profile reached mutual handoff in **11.565 s** median, compared with **23.069 s** on the four-second profile. Both profiles received **33.20 MB** of response bodies across the two peers. This was discovery through local store handlers with the WASM preloaded. A constrained radio can place the store client on a gateway and budget the radio link separately. [Profiles, raw observations and replay command](https://github.com/p2party/p2party-js/blob/master/examples/browser-rendezvous/README.md#what-the-browser-spent-on-discovery) · [Matrix and LoRa adapter design](https://github.com/p2party/p2party-js/blob/master/docs/transport-adapters.md)

## Use the binary codec on its own

A caller can give the codec its own schema. Decoding checks that the bytes have the unique canonical encoding of that value.

```js
import { encodeCanonical, decodeCanonicalStrict } from "@p2party/rendezvous";

const schema = {
  kind: "record",
  name: "Revision",
  fields: [{ name: "number", type: { kind: "u32" } }],
};
const wire = encodeCanonical(schema, { number: 17 });
console.log(decodeCanonicalStrict(schema, wire).number); // 17
```

The API also exposes `PrototypeStoreClient` for lower-level requests, signed descriptor and route validation, window calculations, and encoders for checkpoints, appends and leases.

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rendezvous": "https://cdn.p2party.com/rendezvous@0.1.0/rendezvous.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.3/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.3/protocol.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs"
    }
  }
</script>
<script type="module">
  import * as rendezvous from "@p2party/rendezvous";
</script>
```

</details>

[Browser trial](https://github.com/p2party/p2party-js/blob/master/examples/browser-rendezvous/README.md) · [Measurements and limitations](https://github.com/p2party/p2party-js/blob/master/examples/browser-rendezvous/compact-profile.md) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/rendezvous/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
