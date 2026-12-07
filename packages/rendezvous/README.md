# @p2party/rendezvous

An experimental introduction protocol for two browsers. Peers use a pair of stores to exchange the records that let them find one another. The package includes the client, the store wire format and the delivery profiles.

```sh
npm install @p2party/rendezvous
```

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

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rendezvous": "https://cdn.p2party.com/rendezvous@0.1.0/rendezvous.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.2/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.2/protocol.mjs",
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
