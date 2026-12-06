# @p2party/session

The protocol-v4 session: the handshake (X25519 with ML-KEM-512, 768 or 1024, CPace for a PIN, and three chained key confirmations), the per-peer Double Ratchet with sparse post-quantum healing, and confirmed messages and files in fixed-size frames. It runs in a browser, Node or Bun, over any transport you supply, without IndexedDB, WebRTC or a page.

`./identity` keeps the account identity of a browser in IndexedDB, with its recovery phrase, and deletes it. `./contact-verifier` checks a contact's signature without loading the session.

Version 0.1.0. [Changelog](CHANGELOG.md) · [Session API](../../docs/session-api.md) · [Protocol-v4 security boundary](../../docs/protocol-v4-security.md) · [Getting started](../../docs/getting-started.md)

## Entries

| Import                              | What it holds                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@p2party/session`                  | `createSession`, `restoreSession`, `generateSessionIdentity`, the confirmed file sender and receiver, `SessionReplayError`.                                                                                                                                                                                                                                                     |
| `@p2party/session/identity`         | The account identity: `createRecoverableIdentity`, `restoreIdentityFromMnemonic`, `getIdentityBackupStatus`, `purgeIdentity`, which deletes the identity alone, and `purgeStorage(targets, forget)`, for a package with stores of its own: it deletes the identity and exactly the stores the caller names. An application that uses rooms calls `purge()` of `@p2party/rooms`. |
| `@p2party/session/contact-verifier` | `readSigningIdentityId` and the contact signature check.                                                                                                                                                                                                                                                                                                                        |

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
    "@p2party/session": "https://github.com/p2party/p2party-js/releases/download/session-v0.1.0/p2party-session-0.1.0.tgz",
    "@p2party/crypto": "https://github.com/p2party/p2party-js/releases/download/crypto-v0.1.0/p2party-crypto-0.1.0.tgz",
    "@p2party/protocol": "https://github.com/p2party/p2party-js/releases/download/protocol-v0.1.0/p2party-protocol-0.1.0.tgz"
  }
}
```

npm then installs one copy of each and records its SHA-512 in the lock file. If a URL a package names is missing from your list, npm stops with an error rather than install it. Each release carries the tarball's SHA-512 in a `.sha512` file next to it: `shasum -a 512 -c p2party-session-0.1.0.tgz.sha512`.

## Without a bundler

Each release is also on the CDN under `https://cdn.p2party.com/session@0.1.0/`, byte for byte the files of `lib/` in the tarball. A page that loads the ES modules from there maps every `@p2party` name it reaches:

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.0/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.0/protocol.mjs"
    }
  }
</script>
<script type="module">
  import * as session from "@p2party/session";
</script>
```

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md). Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
