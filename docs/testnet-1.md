# The P2Party testnet

The P2Party testnet (Testnet 1) has one public validator and 128 valueless whole units. Server 0.5.0 accepts an ordinary payment from an older unit at height 4. An offline holder can return with the existing backup. The payment itself proves ownership, and an unused receive request issued before activation can still receive funds. The public genesis, chain IDs and historical receipts carry forward. [Protocol and upgrade references](https://p2party.com/protocol/#testnet-1-upgrade-at-height-4) · [Testnet explorer](https://p2party.com/explorer/testnet/)

The browser wallet lets you create a testnet wallet, restore your latest encrypted backup with its separate recovery code, and check for payments received while you were away. The examples below use the JavaScript client. [Open the P2PARTY wallet](https://p2party.com/wallet/) · [Wallet help](https://p2party.com/wallet/help/)

| Setting                                    | Testnet value                                                         |
| ------------------------------------------ | --------------------------------------------------------------------- |
| JSON-RPC 2.0                               | `https://signaling.p2party.com/rpc`                                   |
| Health                                     | [Validator health endpoint](https://signaling.p2party.com/rpc/health) |
| Numeric provider chain ID                  | `1345474644` (`0x50325054`)                                           |
| Native chain ID signed into every transfer | `0x09a0ffa8e6af6aeb11d26671c6c76648965d60509cc3b7a1a4b454b6ec73c760`  |
| Native signature suites                    | `1` ML-DSA-65; `2` SLH-DSA-SHA2-192s                                  |

## Read the network without a wallet

```sh
curl -fsS -H 'Content-Type: application/json' \
  --data '[{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":2,"method":"demos_getHead","params":[]},{"jsonrpc":"2.0","id":3,"method":"demos_getProtocol","params":[]}]' \
  https://signaling.p2party.com/rpc
```

Read the numeric chain ID, native head and upgrade policy. Compare the policy's chain ID, canonical genesis fingerprint, activation height, direct-payment height and native rules digest with the `testnet1Upgrade` pins from the client before signing. The testnet’s canonical genesis fingerprint is `0x6bd2366c1034c93827cb1a79118f3cd18d403a35865e4baed5f2d3b3f6adab21`. The SHA-256 checksum of the downloadable JSON file is `38d42d50a5a6d5ceb43fd6f63235e542716b1df5ccff59161c5fd7810aed17c6`. Wallet receive requests use the file checksum. [Public genesis](https://p2party.com/downloads/testnet-1/genesis.json) · [Genesis checksum](https://p2party.com/downloads/testnet-1/genesis.json.sha256)

### Verify the first public transfers

Height 1 granted one existing weight-one unit. At height 2 an ethers client spent it with ML-DSA-65 into a suite-2 commitment. At height 3 a viem client spent the same unit with SLH-DSA-SHA2-192s into a fresh suite-1 commitment. Both clients checked historical balances. Replaying their exact signed bytes returned their existing receipts. The final output retained weight one.

```sh
curl -fsS -H 'Content-Type: application/json' \
  --data '[{"jsonrpc":"2.0","id":2,"method":"demos_getTransferByHeight","params":["0x2"]},{"jsonrpc":"2.0","id":3,"method":"demos_getTransferByHeight","params":["0x3"]}]' \
  https://signaling.p2party.com/rpc |
  jq 'sort_by(.id) | map(.result | {height, id, inputId, outputId})'
```

Compare the height-2 `outputId` with the height-3 `inputId`. Query `demos_getUnit` with the height-3 `outputId` to read its suite and `0x1` weight. The by-height queries identify the transfers even after a later spend.

## Install the wallet client

Use Node 26.13.1 or later in a new local directory. Download the package and checksum, verify the archive, then install that file. The expected wallet SHA-256 is `0da4c72f595979bfc58e817572a51ecb42c1eef6a8468e239cce2500f7a7653d`. The source archive includes the client implementation, lockfile and tests. [Client source](https://p2party.com/downloads/testnet-1/p2party-ledger-client-0.3.0-testnet.1-source.tar.gz) · [Source checksum](https://p2party.com/downloads/testnet-1/p2party-ledger-client-0.3.0-testnet.1-source.tar.gz.sha256)

```sh
base=https://p2party.com/downloads/testnet-1
pkg=p2party-ledger-client-0.3.0-testnet.1.tgz
curl -fsSLO "$base/$pkg"
curl -fsSLO "$base/$pkg.sha256"
shasum -a 256 -c "$pkg.sha256"
npm install "./$pkg"
```

## Request one test unit

Open the wallet, choose **Create a wallet** or **Restore a wallet**, and save the backup and recovery code separately. Under **Receive a payment**, export the format-2 public request. Give a payer that text, QR code or public file. To ask the testnet operator for one unit, attach only the public request to a **Testnet unit request**. When you reconnect, use **Check for payments** to update the balance and verify the receipt on your device. [Browser wallet](https://p2party.com/wallet/) · [Request one valueless unit](https://github.com/p2party/p2party-js/issues/new?title=Testnet%20unit%20request)

For a command-line wallet, generate a supported post-quantum key and a random 32-byte nonce. `receiveOwnerV2(testnet1Upgrade.chainId, signer, nonce)` returns the new recipient descriptor. The wallet client README includes a runnable Node example that saves the private files with owner-only permissions and prints a compatible public request. [Create a payment request in Node](https://github.com/p2party/p2party-server/blob/8deb37dd23b70546da394a02b5fd192912da7c18/clients/evm/README.md#receive-a-test-unit)

## Verify and spend a unit

Read the unit with `demos_getUnit`. Confirm its full commitment, suite, weight of one and unspent status. Select the input explicitly. Call `signPaymentV2` with that input, the recipient’s unused public request and the original signer and nonce. This works for both generations of receive request. Set a last acceptable height within the next 86,400 heights and review the amount, recipient and fee.

Ethers and viem send the signed bytes using `demos_sendRawTransfer`. Keep those bytes until you can verify the receipt. After a timeout, calculate `ledgerTransferIds(wire, testnet1Upgrade.chainId).id` and look it up with `demos_getTransfer`, or resubmit the identical bytes. Compare the receipt’s input and output IDs with the ones you computed. [Ethers and viem signing examples](https://github.com/p2party/p2party-server/blob/8deb37dd23b70546da394a02b5fd192912da7c18/clients/evm/README.md#upgrade-or-spend-a-unit)

## What the receipt establishes

A receipt records acceptance in this validator's log. Proof of stake, independent validator agreement, economic finality, public minting and mainnet monetary rules are outside this testnet. The Ethereum-compatible read methods expose the network ID, height and native unit weight for a read handle. The RPC does not execute EVM contracts or accept Ethereum transactions.
