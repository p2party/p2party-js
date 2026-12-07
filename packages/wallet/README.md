# @p2party/wallet

Client-side tools for the p2party testnet. Open an encrypted backup, inspect the public ledger and prepare a payment request from a browser or Node 26. Test units have no monetary value.

```sh
npm install @p2party/wallet
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/wallet/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/wallet/src)

## Open a backup in another wallet application

A desktop wallet or offline testnet client can open the same encrypted archive as the web wallet. The caller supplies the archive text, its separately saved recovery code, and its own policy for retired suites. The function below produces a public payment request and closes the wallet before returning.

```js
import { restoreWallet } from "@p2party/wallet/core";

export async function receiveRequest(archive, recoveryCode, rules) {
  const wallet = await restoreWallet(archive, recoveryCode, rules);
  try {
    return wallet.paymentRequest(wallet.accounts[0].commitment, 2);
  } finally {
    wallet.lock();
  }
}
```

Use `prepareNewWallet(suite, rules)` for a fresh wallet. It returns a pending backup with `archive`, `filename` and a one-time `getRecoveryCode()`. Have the user save the archive and code separately. Call `confirm(savedFileText, code)` to verify the saved file and open the wallet, or `cancel()` to abandon it. An opened wallet can prepare another receive request and sign a payment. Submission and network policy belong to the application.

`parsePaymentRequest` reads an incoming request. `composeTransfer` builds a transfer request from an input and destination. `verifyPublicHistory` checks a ledger history, and `reconcileReceives` compares the wallet's receive records with the verified ledger state. These formats and signatures belong to this testnet.

Restoring a synthetic encrypted one-account backup took a median **1.63 ms** (p95 **1.95 ms**) on Node 26, Apple M2 Max, across 20 restores. Ledger synchronization and signing were outside the timed operation. [Timings and reproduction steps](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md)

A WebRTC room integration can supply a supported contact signer from the ledger client directly. Creating a room requires neither a wallet backup nor testnet funds. [Signer configuration in the two-browser example](https://p2party.com/developers/#send-a-message-between-two-browsers)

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
