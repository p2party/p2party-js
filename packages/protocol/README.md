# @p2party/protocol

What travels on the wire and what an operator publishes, without I/O and without cryptography of its own: the fixed 65,490-byte frames and their constants, message metadata and types, the signed server descriptor, and the canonical forms of IP addresses. A session hands back opaque fixed-size frames; an adapter checks their length and version with these values rather than copies.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Wire format](../../docs/wire-format.md)

## Entries

| Import              | What it holds                                                                                                                                                                                                                        |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@p2party/protocol` | `PROTOCOL_VERSION`, the frame lengths, `readServerDescriptor`, `canonicalIp`, the metadata and message types; `fromBase64Url`, which reads base64url only in its one canonical spelling, and `BASE64URL`, the options that write it. |

It uses no other `@p2party` package.

## Install

Every `@p2party` package is the tarball of its GitHub release, named by its URL. npm 12 installs a package from a URL only when `allow-remote` lets it. Set, in the application's `.npmrc`:

```ini
allow-remote=root
```

With `root`, npm installs a URL only when the application's own `package.json` lists it, so list every `@p2party` package the application receives, the ones this package uses as well:

```json
{
  "dependencies": {
    "@p2party/protocol": "https://github.com/p2party/p2party-js/releases/download/protocol-v0.1.0/p2party-protocol-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-protocol-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/protocol@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.0/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as protocol from "@p2party/protocol";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
