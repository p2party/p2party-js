# @p2party/rooms

Rooms kept by their members: created in a browser, entered by an invitation link or by two words and a PIN at a door one member holds on a signaling server (protocol 8). Every text and file is sealed for one recipient alone, and every file chunk is checked against its author's signed root. The package owns the links, the door, the encryption and the files; the application owns the page.

`purge()` deletes the identity and everything the rooms keep in this browser. `./words` is the room words list, small enough for a page that only suggests words.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Room API](../../docs/room-api.md) · [Design and wire](../../docs/one-room.md)

## Entries

| Import                 | What it holds                                                                                                                                                      |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@p2party/rooms`       | `configureRoom`, `createDynamicGroup`, `joinByLink`, `enterThroughDoor`, invitations, reloads, envelopes, `purge` and the rest. [Room API](../../docs/room-api.md) |
| `@p2party/rooms/words` | `suggestRoomWords` and the room words list.                                                                                                                        |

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
    "@p2party/rooms": "https://github.com/p2party/p2party-js/releases/download/rooms-v0.1.0/p2party-rooms-0.1.0.tgz",
    "@p2party/crypto": "https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.0/p2party-crypto-0.1.0.tgz",
    "@p2party/protocol": "https://github.com/p2party/p2party-js/releases/download/protocol-v0.1.0/p2party-protocol-0.1.0.tgz",
    "@p2party/session": "https://github.com/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
    "@p2party/net": "https://github.com/p2party/p2party-js/releases/download/net-v0.1.0/p2party-net-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-rooms-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/rooms@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rooms": "https://cdn.p2party.com/rooms@0.1.0/rooms.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.0/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.0/protocol.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs"
    }
  }
</script>
<script type="module">
  import * as rooms from "@p2party/rooms";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
