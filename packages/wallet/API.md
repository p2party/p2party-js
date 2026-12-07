# @p2party/wallet API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/wallet`

### Values

- [`VERSION`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/index.mjs#L6)
  This package's version, as its package.json gives it.

## `@p2party/wallet/format`

### Functions

- [`bytes(value: unknown, min: number, max: number)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L261) → `Uint8Array<ArrayBufferLike>`
  The bytes of a canonical base64url field of `min` to `max` bytes; an Error otherwise.
- [`checkSuite(suite: unknown)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L246) → `void`
  A WalletError unless `suite` is one a wallet restores.
- [`exactFields(value: unknown, names: readonly string[])`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L231) → `boolean`
  Whether `value` is a plain object with exactly the own properties `names`.
- [`observeSuitePolicy(result: unknown)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L110) → `void`
  Take the suite policy a validator returned, if it is valid and no older or wider than the one taken before; a WalletError otherwise. Receive requests and signatures then use only the suites it allows.
- [`packArchive(data: WalletData, key: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L286) → `Promise<string>`
  Seal a backup under its 32-byte key: a JSON Web Encryption, compact.
- [`readSuiteRules(rules: unknown)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L163) → `SuiteRules`
  The suites an application has retired for new uses, as it passes them: `{ retiredReceives, retiredSignatures }`, each a list of suite ids (the `wallet` part of p2party.com's crypto-policy.json). Anything else is a WalletError: a wallet never guesses which suites are retired.
- [`receivingSuites(rules: SuiteRules)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L203) → `(3 | 1 | 2 | 4)[]`
  The suites a new receive request may use.
- [`requireActiveSuite(id: number, purpose: "receive" | "sign", rules: SuiteRules)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L183) → `void`
  A WalletError unless `id` may be used for `purpose` under `rules` and the last policy a validator returned.
- [`requireWallet(ok: unknown, message: string)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L221) → `void`
  A WalletError with `message` unless `ok`.
- [`reviewPayment(request: unknown, accounts: readonly Owner[])`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L385) → `ReviewedPayment`
  Check a transfer that one of `accounts` makes, and return it as a person reads it; a WalletError for anything else.
- [`suiteName(id: number)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L94) → `string`
  A suite's name for a person, such as "ML-DSA-65".
- [`unpackArchive(archive: unknown, code: unknown)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L305) → `Promise<{ key: Uint8Array; data: WalletData; }>`
  Open a backup with its recovery code (`P2W1-…`); a WalletError for any backup or code that does not open, whatever the reason. The caller wipes the key it returns.

### Classes

- [`WalletError`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L213)
  A failure the wallet words for a person: its message can be shown.

### Values

- [`ALGORITHMS`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L83)
  The suites a wallet restores, by id, with their algorithms.
- [`BASE64URL`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L77)
  Byte fields: base64url without padding (RFC 4648 section 5), as the platform writes them.
- [`CHAIN`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L65)
  The testnet's chain id.
- [`GENESIS`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L67)
- [`HEADER`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L74)
  The protected header of every backup.
- [`MAX_ARCHIVE`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L72)
  The longest backup the wallet opens, in characters.
- [`MAX_RECORDS`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L210)
  The most receive requests a backup holds.
- [`PROOF_CHAIN`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L69)

### Types

- [`PaymentProposal`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L41)
  A transfer to review: one unspent unit of this wallet, its recipient and the height after which the transfer expires.
- [`ReviewedPayment`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L52)
  A transfer as the wallet reviewed it, for a person to read before it is signed: heights and weights are decimal strings.
- [`SuiteRules`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L12)
  The suites an application has retired for new uses: lists of suite ids.
- [`WalletData`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L29)
  What a backup holds, once opened.
- [`WalletRecord`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/format.mjs#L20)
  One receive request of a backup: its key and nonce in base64url, its suite and the commitment they make.

## `@p2party/wallet/snapshot`

### Functions

- [`canonicalSnapshot(snapshot: Snapshot)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/snapshot.mjs#L108) → `string`
  A snapshot in its one canonical text: the same units in any order give the same text.
- [`reportedBalance(snapshot: unknown, accounts: readonly Owner[])`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/snapshot.mjs#L40) → `{ amount: string; height: string; }`
  How many of a snapshot's units `accounts` own, and at what height, both as decimal strings; a WalletError for a snapshot that is not complete and valid.
- [`snapshotFingerprint(snapshot: Snapshot)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/snapshot.mjs#L131) → `Promise<string>`
  The SHA-512 of a snapshot's canonical text, in hex.

### Values

- [`CANONICAL_GENESIS`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/snapshot.mjs#L29)
  The decoded genesis the snapshots name.

### Types

- [`Snapshot`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/snapshot.mjs#L17)
  Every unspent unit of the testnet at one height.
- [`SnapshotUnit`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/snapshot.mjs#L8)
  One unit of the testnet in a snapshot.

## `@p2party/wallet/core`

### Functions

- [`prepareNewWallet(suite: 3 | 1 | 2 | 4, rules: SuiteRules)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/core.mjs#L153) → `Promise<PendingBackup>`
  A new wallet's first backup, with one receive request of `suite`.
- [`restoreWallet(archive: string, code: string, rules: SuiteRules, progress: ((opened: number, total: number) => void) | undefined)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/core.mjs#L93) → `Promise<OpenedWallet>`
  Open a wallet from its backup and recovery code, checking every key against the request it makes; a WalletError otherwise.

### Types

- [`OpenedWallet`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/core.mjs#L55)
  A wallet opened from its backup, in this tab's memory only. `lock` wipes its keys; after it, every method that needs a key fails.
  - `upgradedOwner(commitment: '0x${string}')` → `Owner`
  - `reviewTransfer(request: TransferRequest)` → `ReviewedPayment`
  - `prepareReceive(suite: 3 | 1 | 2 | 4)` → `Promise<PendingBackup>`
  - `paymentRequest(commitment: '0x${string}', version?: 1 | 2 | undefined)` → `string`
  - `balance(snapshot: unknown)` → `Promise<{ amount: string; height: string; fingerprint: string; }>`
  - `prove(commitment: '0x${string}')` → `Promise<SignedTransfer>`
  - `signPayment(request: TransferRequest, headHeight?: bigint | '0x${string}' | undefined)` → `Promise<SignedTransfer>`
  - `claimUnit(input: Unit, height: bigint)` → `Promise<SignedTransfer>`
  - `lock()` → `void`
- [`ReceiveAccount`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/core.mjs#L34)
  One receive request of an opened wallet, with its read handle.
- [`SignedTransfer`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/core.mjs#L40)
  A signed transfer, ready to send: its wire bytes and the ids they give. A version-1 transfer also names the receive request that spends.

## `@p2party/wallet/keys`

### Functions

- [`generateNativeReceive(suite: 3 | 1 | 2 | 4)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/keys.mjs#L138) → `Promise<{ der: Uint8Array; publicKey: Uint8Array; }>`
  A new receiving key of `suite` (1, ML-DSA-65, or 2, SLH-DSA-SHA2-192s): its PKCS#8 DER, which the caller wipes, and its public key.
- [`importSigner(der: Uint8Array<ArrayBufferLike>, suite: 3 | 1 | 2 | 4)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/keys.mjs#L71) → `WalletSigner`
  Open the spending key of a backup's receive request: its PKCS#8 DER (RFC 9881 for ML-DSA-65, RFC 9909 for SLH-DSA-SHA2-192s) for `suite`; an Error for any other encoding or suite.

### Types

- [`WalletSigner`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/keys.mjs#L14)
  A spending key opened from a backup. `lock` wipes it, and it signs nothing after.
  - `sign(digest: Uint8Array<ArrayBufferLike>, context?: Uint8Array<ArrayBufferLike> | undefined)` → `Uint8Array<ArrayBufferLike> | Promise<Uint8Array<ArrayBufferLike>>`
  - `lock()` → `void`

## `@p2party/wallet/catch-up`

### Functions

- [`catchUpSession(checkpoint: Checkpoint, activationHeight: bigint | undefined)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/catch-up.mjs#L30) → `CatchUpSession`
  A catch-up from `checkpoint` to the validator's head.

### Types

- [`CatchUpSession`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/catch-up.mjs#L13)
  A catch-up with a validator: `accept` takes each message it sends and returns the acknowledgement to send back, or, after the last page, the evidence it verified. Any message out of turn cancels it with a WalletError.
  - `cancel()` → `void`
  - `accept(message: unknown, signal?: AbortSignal | undefined)`

## `@p2party/wallet/reconcile`

### Functions

- [`reconcileReceives(accounts: readonly Owner[], { snapshot, created, spent }: { snapshot: Snapshot; created?: Map<Hex, Hex>; spent?: Map<Hex, SpentUnit>; })`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/reconcile.mjs#L30) → `Map<string, Readonly<ReceiveStatus>>`
  The status of each of `accounts`, keyed `"<suite>:<commitment>"`.

### Types

- [`ReceiveStatus`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/reconcile.mjs#L10)
  What became of one receive request. Heights are decimal strings. `verified` says whether the public history was replayed: without it, a request with no unit is "unknown", not "awaiting".

## `@p2party/wallet/public-ledger`

### Functions

- [`createReplay(checkpoint: Checkpoint, headHeight: '0x${string}', headMoveId: '0x${string}' | null, activationHeight?: bigint | undefined)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/public-ledger.mjs#L289) → `Replay`
  Start a replay of the public history from `checkpoint` to the head at `headHeight`, whose last move is `headMoveId` (null when not checked).
- [`verifyPublicHistory(checkpoint: Checkpoint, response: unknown, signal: AbortSignal | undefined, activationHeight: bigint | undefined)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/public-ledger.mjs#L387) → `Promise<Snapshot>`
  Replay a whole version-one history response, of at most 256 receipts, and return the head's snapshot it verified; a WalletError otherwise.

### Types

- [`Checkpoint`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/public-ledger.mjs#L28)
  A pinned point of the public history: the snapshot at its height and every unit spent before it.
- [`HistoryEvidence`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/public-ledger.mjs#L46)
  What a replay verified: the snapshot at the head, the height each unit was created at (by unit id) and each spent unit (by commitment).
- [`Replay`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/public-ledger.mjs#L55)
  A replay of the public receipts from a checkpoint to a head, page by page. Any receipt that does not verify ends it with a WalletError.
  - `append(after: '0x${string}', wires: '0x${string}'[], signal?: AbortSignal | undefined)` → `Promise<void>`
  - `finish(snapshot: unknown)` → `HistoryEvidence`
  - `cancel()` → `void`
- [`SpentUnit`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/public-ledger.mjs#L35)
  A spent unit, with the heights the replay saw it created and spent.

## `@p2party/wallet/receive`

### Functions

- [`composeTransfer(input: Unit, requestText: string, expiryHeight: '0x${string}')`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive.mjs#L118) → `PaymentProposal & { version?: 2; } & { version: 2; }`
  The transfer of `input`, one unspent unit, that pays the request in `requestText`, expiring after `expiryHeight`.
- [`parsePaymentRequest(text: unknown)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive.mjs#L71) → `PaymentRequest`
  Read a payment request's text; a WalletError for anything but one valid request of the testnet.
- [`requestQrDataUrl(text: string)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive.mjs#L140) → `string`
  A payment request drawn as a QR code, as a `data:` URL of an image.
- [`serializePaymentRequest(owner: Owner, version?: 1 | 2 | undefined)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive.mjs#L53) → `string`
  The text of a payment request to `owner`, in the request's version.

### Types

- [`PaymentRequest`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive.mjs#L16)
  A payment request, as {@link parsePaymentRequest} reads it: one unit to `recipient`.
- [`TransferRequest`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive.mjs#L28)
  A transfer that pays a request, for `reviewTransfer` and `signPayment` of an opened wallet.

## `@p2party/wallet/receive-kit`

### Functions

- [`archiveFilename(walletId: string, revision: number)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive-kit.mjs#L171) → `string`
  The file name of a wallet's backup at a revision.
- [`prepareKit(suite: 3 | 1 | 2 | 4, rules: SuiteRules, base: BackupBase | null, restore: (archive: string, code: string) => Promise<OpenedWallet>, onClose: ((confirmed: boolean) => void) | undefined)`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive-kit.mjs#L74) → `Promise<PendingBackup>`
  A backup with a new receive request of `suite`: a new wallet's when `base` is null, otherwise the opened wallet's with one more.

### Types

- [`BackupBase`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive-kit.mjs#L35)
  The opened wallet's backup that a new receive request extends.
- [`PendingBackup`](https://github.com/p2party/p2party-js/blob/wallet-v0.1.2/packages/wallet/src/browser/receive-kit.mjs#L24)
  A backup with one more receive request, not yet in use: the person saves `archive` as `filename`, and `confirm` opens the wallet from the file they chose and the code they typed, which must be the same. `cancel`, or a confirmed backup, ends it: `archive` is then null.
  - `getRecoveryCode()` → `string`
  - `cancel()` → `void`
  - `confirm(fileContents: string, code: string)` → `Promise<OpenedWallet>`
