# @p2party/net

The network clients a room uses: the signed directory of operators and the choice of one for a room (`loadDirectory`, `pickForRoom`), relay grants, the admission work an operator asks of a newcomer, the observation of a browser's ICE connection, the DTLS fingerprint of an SDP, and bounded reads of an HTTP body.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Room API](../../docs/room-api.md)

## Entries

| Import         | What it holds                                                                                                |
| -------------- | ------------------------------------------------------------------------------------------------------------ |
| `@p2party/net` | `loadDirectory`, `pickForRoom`, `readRelayGrant`, `solveAdmissionWork`, `observeIceConnection` and the rest. |

It imports `@p2party/crypto` and `@p2party/protocol` by name and never bundles them, so an application holds one copy of each and one WebAssembly loader.

## Install

Every `@p2party` package is the tarball of its GitHub release, named by its URL. npm 12 installs a package from a URL only when `allow-remote` lets it. Set, in the application's `.npmrc`:

```ini
allow-remote=root
@p2party:registry=https://p2party-has-no-registry.invalid/
```

The second line points every `@p2party` name at an address that never resolves, so npm never fetches one from the public registry: a package named by a version instead of its release URL fails to install rather than installing whatever is published under that name.

With `root`, npm installs a URL only when the application's own `package.json` lists it, so list every `@p2party` package the application receives, the ones this package uses as well:

```json
{
  "dependencies": {
    "@p2party/net": "https://github.com/p2party/p2party-js/releases/download/net-v0.1.0/p2party-net-0.1.0.tgz",
    "@p2party/crypto": "https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.0/p2party-crypto-0.1.0.tgz",
    "@p2party/protocol": "https://github.com/p2party/p2party-js/releases/download/protocol-v0.1.0/p2party-protocol-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-net-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/net@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.0/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.0/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as net from "@p2party/net";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
