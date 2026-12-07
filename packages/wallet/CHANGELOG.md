# Changelog

All notable changes to `@p2party/wallet` are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.4]

Keep benchmark results in the linked measurement report.

## [0.1.3]

Document measured backup restoration and the signer boundary for room integrations.

## [0.1.2]

Rewrite the package guide around a working example and its public API.

## [0.1.1]

First publication. The release tests now run independently of tags on the source repository.

## [0.1.0]

The first release of the wallet as a package of its own, for the testnet.

- The main entry `@p2party/wallet` exports `VERSION`, this package's version; every other part stays an entry of its own.
- The wallet's logic moves out of the website (p2party.com, commit `e22e2ce`) unchanged: the encrypted backup, the spending and receiving keys, the public ledger reader with its checkpoints, catch-up, the matching of payment requests, payment requests with their QR codes, and receive kits. The pages that show a wallet stay with the website.
- The suites retired for new uses come from the application: `restoreWallet`, `prepareNewWallet`, `prepareKit`, `receivingSuites` and `requireActiveSuite` take `{ retiredReceives, retiredSignatures }` and refuse to run without it. The website's copy of `crypto-policy.json` stays the only one; the wallet no longer carries its own.
- It uses `@p2party/ledger-client` 0.7.2-testnet.2 from npm, the same tarball as its GitHub release in p2party-server, for the ledger's formats, hashes and signatures. Installing the wallet needs no `allow-remote` setting.
- Its tests run in Node 26 with `npm test`, against backups made by an independent Node producer.
- Types: each entry names its declarations (`types/<entry>.d.mts`), emitted from the JSDoc of its sources when the package is packed (`npm run types` emits them locally). Every export carries its types: `SuiteRules`, `WalletData`, `Snapshot`, `OpenedWallet`, `PendingBackup`, `WalletSigner`, `Checkpoint`, `HistoryEvidence`, `ReceiveStatus`, `PaymentRequest`, `TransferRequest` and the rest are exported as types from the entry that defines them.
- Hex, UTF-8 and base64url are the platform's (`toHex`, `Uint8Array.fromHex`, `TextEncoder`, `toBase64`, `Uint8Array.fromBase64`). `./format` exports `BASE64URL`, the options that write a byte field. A backup's byte fields are read as before, only in their canonical spelling; a field the platform cannot read at all now fails with `Invalid encoding` like every other bad field. jose is used for JSON Web Encryption only. `tests/encoding.node.mjs` holds each codec to the helper it replaced.
- One SHA-512, one join and one constant-time comparison, in `src/bytes.mjs`: the wallet does not depend on `@p2party/crypto`, which has them for the other packages. The snapshot fingerprint no longer has a branch for Bun, whose WebCrypto gives the same digest, and `@p2party/wallet` no longer depends on `@noble/hashes`, whose `concatBytes` was its last use (`tests/bytes.node.mjs` holds each to what it replaced).
