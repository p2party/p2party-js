# @p2party/wallet

Client-side tools for the p2party testnet. Open an encrypted backup, inspect the public ledger and prepare a payment request from a browser or Node 26. Test units have no monetary value.

```sh
npm install @p2party/wallet
```

## Choose a receive suite

A wallet application supplies its policy for new receive requests and signatures. For example, an application that accepts both testnet suites can list them by name.

```js
import { receivingSuites, suiteName } from "@p2party/wallet/format";

const rules = { retiredReceives: [], retiredSignatures: [] };
console.log(receivingSuites(rules).map(suiteName));
```

Pass the application's actual rules when you create or restore a wallet. A retirement limits new uses of a suite. A history reader still needs to verify older transfers.

| Task                                                | Package entry                 |
| --------------------------------------------------- | ----------------------------- |
| Create a wallet or open an encrypted backup         | `/core`, `/format`            |
| Import spending keys or generate a receiving key    | `/keys`                       |
| Prepare a request, a QR code or a receive kit       | `/receive`, `/receive-kit`    |
| Verify receipts and catch up with the public ledger | `/public-ledger`, `/catch-up` |
| Read a balance and match requests to unspent units  | `/snapshot`, `/reconcile`     |

The package ships JavaScript source with TypeScript declarations. The ledger client supplies the signing and verification implementation. Its embedded WebAssembly adds about 1.9 MB to entries that load it. A wallet can defer importing `/catch-up` until the user chooses to sync.

[Testnet guide](https://github.com/p2party/p2party-js/blob/master/docs/testnet-1.md) · [Ledger client](https://github.com/p2party/p2party-server/tree/master/clients/evm) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/wallet/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
