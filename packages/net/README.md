# @p2party/net

The network clients a room uses: the signed directory of operators and the choice of one for a room (`loadDirectory`, `pickForRoom`), relay grants, the admission work an operator asks of a newcomer, the observation of a browser's ICE connection, the DTLS fingerprint of an SDP, and bounded reads of an HTTP body.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Room API](../../docs/room-api.md)

## Entries

| Import         | What it holds                                                                                                |
| -------------- | ------------------------------------------------------------------------------------------------------------ |
| `@p2party/net` | `loadDirectory`, `pickForRoom`, `readRelayGrant`, `solveAdmissionWork`, `observeIceConnection` and the rest. |

It imports `@p2party/crypto` and `@p2party/protocol` by name and never bundles them, so an application holds one copy of each and one WebAssembly loader.

## Install

```sh
npm install @p2party/net
```

npm installs the `@p2party` packages it uses at the exact versions it names, one copy of each, and records each one's SHA-512 in the lock file. Every version on npm is the tarball of its GitHub release (tag `net-v<version>`), byte for byte: npm's `dist.integrity` is the SHA-512 in the release's `.sha512` file, in base64 rather than hex. To install the release's file itself, check it first: `shasum -a 512 -c p2party-net-0.1.0.tgz.sha512`, then `npm install ./p2party-net-0.1.0.tgz`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/net@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.1/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.1/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as net from "@p2party/net";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
