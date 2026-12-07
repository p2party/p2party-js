# @p2party/wallet

The wallet for the testnet, without its pages: the encrypted backup, the spending and receiving keys, the reader that checks the public ledger, payment requests and their QR codes. It runs in a browser and in Node 26. The pages that show a wallet, at [p2party.com/wallet/](https://p2party.com/wallet/), stay with the website and use this package.

Version 0.1.1. The testnet is a test network: its units have no value.

## What is in it

| Entry                                     | What it does                                                                                                                                                                     |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@p2party/wallet`                         | `VERSION`, this package's version.                                                                                                                                               |
| `@p2party/wallet/format`                  | The backup: a JSON Web Encryption archive under AES-256-GCM, whose key is the recovery code itself (`P2W1-…`), and the checks that open it. The signing suites a wallet may use. |
| `@p2party/wallet/core`                    | `prepareNewWallet` and `restoreWallet`: a new wallet with its first backup, or a wallet opened from one.                                                                         |
| `@p2party/wallet/keys`                    | `importSigner` and `generateNativeReceive`: spending keys from a backup and new receiving keys. ML-DSA-65 uses Web Crypto where it exists.                                       |
| `@p2party/wallet/snapshot`                | A snapshot of the ledger in one canonical form, its fingerprint, and the balance it reports.                                                                                     |
| `@p2party/wallet/public-ledger`           | `verifyPublicHistory`: replays the public receipts from a pinned checkpoint and checks every signature and transfer on the device.                                               |
| `@p2party/wallet/catch-up`                | `catchUpSession`: fetches the public receipts after the checkpoint, page by page, and hands each page to the reader before fetching more.                                        |
| `@p2party/wallet/reconcile`               | `reconcileReceives`: matches the payment requests in a backup against the unspent units.                                                                                         |
| `@p2party/wallet/receive`                 | Payment requests: write one, read one, compose the transfer that pays it, and draw it as a QR code.                                                                              |
| `@p2party/wallet/receive-kit`             | `prepareKit`: a receiving key and its request in a file of their own.                                                                                                            |
| `@p2party/wallet/checkpoint-history.json` | The checkpoints the reader accepts.                                                                                                                                              |

The application decides which signing suites are retired for new uses, and passes them to every function that checks a suite: `{ retiredReceives, retiredSignatures }`, each a list of suite ids, to `restoreWallet(archive, code, rules, progress)`, `prepareNewWallet(suite, rules)`, `prepareKit(suite, rules, …)`, `receivingSuites(rules)` and `requireActiveSuite(id, purpose, rules)`. The wallet carries no policy of its own and refuses to guess one. p2party.com passes the `wallet` part of its `crypto-policy.json`.

The ledger's own formats, signatures and hashes come from [`@p2party/ledger-client`](https://github.com/p2party/p2party-server/tree/master/clients/evm), which is released from p2party-server.

The package is JavaScript with no build. Each entry has TypeScript declarations beside it, emitted from the JSDoc of its sources when the package is packed: the types each entry exports (`OpenedWallet`, `SuiteRules`, `Snapshot` and the rest) are named in its declarations, and `npm run types -w @p2party/wallet` emits them in a checkout.

## Install

```sh
npm install @p2party/wallet
```

Every version on npm is the tarball of its GitHub release (tag `wallet-v<version>`), byte for byte: npm's `dist.integrity` is the SHA-512 in the release's `.sha512` file, in base64 rather than hex.

The wallet names `@p2party/ledger-client` by its exact version on npm, 0.7.2-testnet.2, whose tarball is the one on its GitHub release in p2party-server (tag `ledger-client-v0.7.2-testnet.2`). npm installs it with the wallet.

## Size

Most entries load the ledger client, and with it the ledger client's compiled wallet: one file of about 1.9 MB with its WebAssembly inside. It compiles on the first hash or signature check, but it is downloaded and parsed with the entry. Bundled with esbuild, `./format`, `./core`, `./keys`, `./public-ledger`, `./catch-up` and `./receive-kit` each carry it; `./snapshot`, `./receive` and `./reconcile` do not. Loaded without a bundler, every entry but `./reconcile` loads it.

A page that only shows a balance it saved earlier needs none of this package. A page that brings a balance up to date checks the ledger's transfer ids and signatures, which the compiled wallet computes, so it needs it; it can load `./catch-up` when the person chooses to sync, or in a worker.

## Tests

From the repository root:

```sh
npm ci
npm test -w @p2party/wallet
```

The tests restore backups made by an independent Node producer (`tests/companion/`), across both signing suites, and check that wrong recovery codes, headers, roots and edited files fail. Set `P2PARTY_WALLET_VERIFIER` to a native verifier to cross-check signed transfers against the C implementation. The root `npm test` runs them too.

## License

Apache 2.0. See [LICENSE.md](../../LICENSE.md).
