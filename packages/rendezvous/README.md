# @p2party/rendezvous

The blind rendezvous: two browsers meet through stores that do not learn who meets whom. The stores' client and wire, the delivery profiles, the room policy and its derivations, the public window a store answers from, and the prototype that runs a whole meeting.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Browser rendezvous example](../../examples/browser-rendezvous/README.md)

## Entries

| Import                | What it holds                                                                                                    |
| --------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `@p2party/rendezvous` | `PrototypeStoreClient`, `runBlindRendezvousPrototype`, the store wire and schemas, the profiles and derivations. |

It imports `@p2party/crypto`, `@p2party/protocol`, `@p2party/session` and `@p2party/net` by name and never bundles them, so an application holds one copy of each and one WebAssembly loader.

## Install

```sh
npm install @p2party/rendezvous
```

npm installs the `@p2party` packages it uses at the exact versions it names, one copy of each, and records each one's SHA-512 in the lock file. Every version on npm is the tarball of its GitHub release (tag `rendezvous-v<version>`), byte for byte: npm's `dist.integrity` is the SHA-512 in the release's `.sha512` file, in base64 rather than hex. To install the release's file itself, check it first: `shasum -a 512 -c p2party-rendezvous-0.1.0.tgz.sha512`, then `npm install ./p2party-rendezvous-0.1.0.tgz`.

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
