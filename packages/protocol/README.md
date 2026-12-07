# @p2party/protocol

What travels on the wire and what an operator publishes, without I/O and without cryptography of its own: the fixed 65,490-byte frames and their constants, message metadata and types, the signed server descriptor, and the canonical forms of IP addresses. A session hands back opaque fixed-size frames; an adapter checks their length and version with these values rather than copies.

Version 0.1.1. [Changelog](CHANGELOG.md) · [Wire format](../../docs/wire-format.md)

## Entries

| Import              | What it holds                                                                                                                                                                                                                        |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@p2party/protocol` | `PROTOCOL_VERSION`, the frame lengths, `readServerDescriptor`, `canonicalIp`, the metadata and message types; `fromBase64Url`, which reads base64url only in its one canonical spelling, and `BASE64URL`, the options that write it. |

It uses no other `@p2party` package.

## Install

```sh
npm install @p2party/protocol
```

npm installs the `@p2party` packages it uses at the exact versions it names, one copy of each, and records each one's SHA-512 in the lock file. Every version on npm is the tarball of its GitHub release (tag `protocol-v<version>`), byte for byte: npm's `dist.integrity` is the SHA-512 in the release's `.sha512` file, in base64 rather than hex. To install the release's file itself, check it first: `shasum -a 512 -c p2party-protocol-0.1.1.tgz.sha512`, then `npm install ./p2party-protocol-0.1.1.tgz`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/protocol@0.1.1/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.1/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as protocol from "@p2party/protocol";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
