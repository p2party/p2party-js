# @p2party/transfers API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/transfers`

### Functions

- [`browserSink(inv: Pickup)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/browser.ts#L197)
  Each close atomically publishes one stripe in OPFS. The SDK verifies it again on restart.
- [`cachePieces(inv: Helper, limits: MemberLimits, options?: { send?: Transport; signal?: AbortSignal; progress?: (bytes: number) => void; })`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/browser.ts#L70) → `Promise<PieceCache>`
- [`call(send: Transport, origin: string, path: string, opts?: RequestOptions)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L65) → `Promise<Response>`
- [`checkHelperPlan(plan: HelperPlan, count: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L32) → `void`
- [`checkOrigin(raw: string)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L163) → `string`
- [`checkShape(count: number, hours: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L72) → `void`
- [`commit(value: unknown)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L86) → `Promise<string>`
- [`countFor(bytes: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L23) → `number`
- [`decode(value: string, length?: number | undefined)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L16) → `Uint8Array<ArrayBuffer>`
- [`digest(input: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/crypto/src/webCryptoSha512.ts#L39) → `Promise<Uint8Array<ArrayBuffer>>`
  SHA-512 over a synchronous snapshot of `input`: the one SHA-512 digest of every
- [`direct(request: Request)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L50) → `Promise<Response>`
- [`encode(value: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L15) → `string`
- [`fetchPiece(host: ReadHost, id: string, stripe: number, label: Label, send: Transport, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L362) → `Promise<Uint8Array<ArrayBuffer>>`
- [`fragment(invite: Invitation)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L204) → `string`
- [`helperPlan(count: number, stride: number, expectedRecipients: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L49) → `HelperPlan`
  Only this allowance leaves the sender. Anyone with the pickup link can still read.
- [`helperSlotLimit(plan: HelperPlan, slot: Slot)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L67) → `number`
  Each eligible stripe has a single volunteer custodian in addition to its durable store.
- [`indexFields(index: PieceIndex)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L102) → `(string | number)[]`
- [`loadIndex(inv: Invitation, send?: Transport, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L313)
- [`parseIndex(index: PieceIndex)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L119) → `{ layout: Uint8Array<ArrayBuffer>; leaves: Uint8Array<ArrayBuffer>; }`
- [`pickup(inv: Pickup, sink: Sink, options?)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L481)
- [`pieceDigest(leaves: Uint8Array<ArrayBufferLike>, stripe: number, label: Label)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L133) → `string`
- [`placement(bits: Uint8Array<ArrayBufferLike>, stripe: number, slot: Slot)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L84) → `Slot`
- [`random(length: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/crypto/src/random.ts#L30) → `Uint8Array<ArrayBuffer>`
  `length` fresh random bytes, of any length: filled 65,536 bytes at a time, the most `getRandomValues` fills in one call.
- [`rarestFirst(work: readonly T[], availability: (item: T) => number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L246) → `T[]`
  Reserve the same work once, even when multiple parallel sources offer it.
- [`readFragment(hash: string)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L207) → `Invitation`
- [`receiptFields(r: Omit<Receipt, "signature">)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L147) → `(string | number)[]`
- [`reserveHelperPieces(inv: Helper, index: PieceIndex, capacity: number, send?: Transport, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L382)
  Reserve disjoint pieces for one volunteer. Each operator sees a fresh, independent read capability.
- [`swarmIntroductions(inv: Invitation, count: number, opts: IntroductionOptions, cache?: PieceCache | undefined)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/introductions.ts#L36)
- [`swarmPeer(count: number, cache?: PieceCache | undefined, options?: ConnectionOptions)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/browser.ts#L326)
  Helper and reader exchange inventory and pieces only on their authenticated DTLS channel.
- [`upload(file: Blob & { name?: string; }, hosts: [UploadHost, UploadHost], hours: 24 | 72 | 120, options?)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L111) → `Promise<{ pickup: Pickup; helper: Helper; helperPieces: number; }>`
- [`verifyCustody(inv: Pickup, index: PieceIndex)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/codec.ts#L69) → `Promise<void>`
- [`verifyIndex(index: PieceIndex, pin: string)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/codec.ts#L58) → `Promise<{ layout: Uint8Array<ArrayBuffer>; leaves: Uint8Array<ArrayBuffer>; }>`

### Classes

- [`ByteRate`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/limits.ts#L2)
  Shared pacing across all requests of a volunteer. Rates are bytes per second.
  - `take(bytes: number, signal?: AbortSignal | undefined)` → `Promise<void>`

### Values

- [`CELLS_PER_STRIPE`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L6)
- [`CELL_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L5)
- [`CLEAR_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L9)
- [`PIECE_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L8)
- [`PROFILES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L10)
- [`STRIPE_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L7)
- [`SWARM_PATH`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L4)
  Version 1 of the link-transfer service. A piece has the same size even at EOF.
- [`VERSION`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/version.ts#L4)
  This package's version, as its package.json gives it.
- [`utf8`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L14)

### Types

- [`Endpoint`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L175)
- [`Helper`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L192)
- [`HelperPlan`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L26)
- [`IntroductionOptions`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/introductions.ts#L22)
  - `send(request: Request)` → `Promise<Response>`
- [`Invitation`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L203)
- [`Label`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L12)
- [`MemberLimits`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L157)
- [`Pickup`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L182)
- [`PieceCache`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/browser.ts#L40)
  - `read(stripe: number, label: Label, signal: AbortSignal)` → `Promise<Uint8Array<ArrayBuffer>>`
  - `close()` → `Promise<void>`
- [`PieceIndex`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L89)
- [`PieceSource`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L339)
  - `has(stripe: number, label: Label)` → `boolean`
  - `get(stripe: number, label: Label, signal: AbortSignal)` → `Promise<Uint8Array<ArrayBuffer>>`
- [`ReadHost`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L179)
- [`Receipt`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L137)
- [`Sink`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L348)
  - `write(stripe: number, offset: number, data: Uint8Array<ArrayBuffer>)` → `Promise<void>`
- [`Slot`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L13)
- [`Term`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L11)
- [`Transport`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L49)
- [`UploadHost`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/client.ts#L56)

## `@p2party/transfers/wire`

### Functions

- [`checkHelperPlan(plan: HelperPlan, count: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L32) → `void`
- [`checkOrigin(raw: string)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L163) → `string`
- [`checkShape(count: number, hours: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L72) → `void`
- [`commit(value: unknown)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L86) → `Promise<string>`
- [`countFor(bytes: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L23) → `number`
- [`decode(value: string, length?: number | undefined)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L16) → `Uint8Array<ArrayBuffer>`
- [`digest(input: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/crypto/src/webCryptoSha512.ts#L39) → `Promise<Uint8Array<ArrayBuffer>>`
  SHA-512 over a synchronous snapshot of `input`: the one SHA-512 digest of every
- [`encode(value: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L15) → `string`
- [`fragment(invite: Invitation)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L204) → `string`
- [`helperPlan(count: number, stride: number, expectedRecipients: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L49) → `HelperPlan`
  Only this allowance leaves the sender. Anyone with the pickup link can still read.
- [`helperSlotLimit(plan: HelperPlan, slot: Slot)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L67) → `number`
  Each eligible stripe has a single volunteer custodian in addition to its durable store.
- [`indexFields(index: PieceIndex)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L102) → `(string | number)[]`
- [`parseIndex(index: PieceIndex)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L119) → `{ layout: Uint8Array<ArrayBuffer>; leaves: Uint8Array<ArrayBuffer>; }`
- [`pieceDigest(leaves: Uint8Array<ArrayBufferLike>, stripe: number, label: Label)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L133) → `string`
- [`placement(bits: Uint8Array<ArrayBufferLike>, stripe: number, slot: Slot)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L84) → `Slot`
- [`random(length: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/crypto/src/random.ts#L30) → `Uint8Array<ArrayBuffer>`
  `length` fresh random bytes, of any length: filled 65,536 bytes at a time, the most `getRandomValues` fills in one call.
- [`rarestFirst(work: readonly T[], availability: (item: T) => number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L246) → `T[]`
  Reserve the same work once, even when multiple parallel sources offer it.
- [`readFragment(hash: string)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L207) → `Invitation`
- [`receiptFields(r: Omit<Receipt, "signature">)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L147) → `(string | number)[]`

### Values

- [`CELLS_PER_STRIPE`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L6)
- [`CELL_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L5)
- [`CLEAR_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L9)
- [`PIECE_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L8)
- [`PROFILES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L10)
- [`STRIPE_BYTES`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L7)
- [`SWARM_PATH`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L4)
  Version 1 of the link-transfer service. A piece has the same size even at EOF.
- [`utf8`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L14)

### Types

- [`Endpoint`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L175)
- [`Helper`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L192)
- [`HelperPlan`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L26)
- [`Invitation`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L203)
- [`Label`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L12)
- [`MemberLimits`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L157)
- [`Pickup`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L182)
- [`PieceIndex`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L89)
- [`ReadHost`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L179)
- [`Receipt`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L137)
- [`Slot`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L13)
- [`Term`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/wire.ts#L11)

## `@p2party/transfers/routing`

### Functions

- [`generateIssuer()`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L260) → `Promise<CryptoKeyPair>`
- [`idleCover(send: Transport, origin: string, budget: number, onSpend: (bytes: number) => void, intervalMs?: number, hops?: number)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L341) → `() => void`
  One optional control exchange reserves BOTH padded bodies and their encapsulation overhead.
- [`issuerFromKeys(name: string, keys: CryptoKeyPair)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L241) → `Promise<{ key: string; issue: (bytes: Uint8Array) => Promise<Uint8Array<ArrayBuffer>>; }>`
- [`mintTicket(policy: TicketPolicy, admission: string, send?: Transport, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L213) → `Promise<string>`
- [`openGateway(seed: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L32) → `Promise<{ key: string; gateway: Gateway; }>`
- [`openIntroduction(key: string, mailbox: string, wire: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L317) → `Promise<any>`
- [`privateTransport(routes: Route[], fetchOuter?: Transport)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L58) → `Transport & { idleFor: (ms: number) => boolean; }`
- [`sealIntroduction(key: string, mailbox: string, value: unknown)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L294) → `Promise<Uint8Array<ArrayBuffer>>`
- [`ticketEpoch()`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L200) → `number`
- [`ticketVerifier(policy: TicketPolicy)`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L265) → `Promise<(tokenString: string) => Promise<string>>`

### Values

- [`ROUTE_MAX`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L24)

### Types

- [`Forwarder`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L45)
- [`Route`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L50)
- [`RouteHop`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L41)
- [`TicketPolicy`](https://github.com/p2party/p2party-js/blob/transfers-v0.1.0/packages/transfers/src/routing.ts#L201)
