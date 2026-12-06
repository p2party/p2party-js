# @p2party/rendezvous

The blind rendezvous: two browsers meet through stores that do not learn who meets whom. The stores' client and wire, the delivery profiles, the room policy and its derivations, the public window a store answers from, and the prototype that runs a whole meeting.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Browser rendezvous example](../../examples/browser-rendezvous/README.md)

## Entries

| Import                | What it holds                                                                                                    |
| --------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `@p2party/rendezvous` | `PrototypeStoreClient`, `runBlindRendezvousPrototype`, the store wire and schemas, the profiles and derivations. |

It imports `@p2party/crypto`, `@p2party/protocol`, `@p2party/session` and `@p2party/net` by name and never bundles them, so an application holds one copy of each and one WebAssembly loader.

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
    "@p2party/rendezvous": "https://github.com/p2party/p2party-js/releases/download/rendezvous-v0.1.0/p2party-rendezvous-0.1.0.tgz",
    "@p2party/crypto": "https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.0/p2party-crypto-0.1.0.tgz",
    "@p2party/protocol": "https://github.com/p2party/p2party-js/releases/download/protocol-v0.1.0/p2party-protocol-0.1.0.tgz",
    "@p2party/session": "https://github.com/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
    "@p2party/net": "https://github.com/p2party/p2party-js/releases/download/net-v0.1.0/p2party-net-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-rendezvous-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/rendezvous@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rendezvous": "https://cdn.p2party.com/rendezvous@0.1.0/rendezvous.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.0/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.0/protocol.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs"
    }
  }
</script>
<script type="module">
  import * as rendezvous from "@p2party/rendezvous";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
