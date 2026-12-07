# @p2party/rendezvous API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/rendezvous`

### Functions

- [`allocationAppendSignedMessage(leaseBody: unknown, sizeClass: number, objectOrdinalWithinAllocation: number, exactFixedObject: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1642) → `Promise<Uint8Array<ArrayBufferLike>>`
  `AllocationAppendSignedMessage = "p2party/allocation-append-signature/v1" || H(Canonical(PublicAllocationLeaseBodyV1)) || Byte(sizeClass) || U32BE(objectOrdinalWithinAllocation) || H(exactFixedObject)`
- [`allocationTokenIssueRequestHash(request: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1606) → `Promise<Uint8Array<ArrayBufferLike>>`
  `TokenIssueRequestHash = H("p2party/allocation-token-issue-request/v1" || Canonical(AllocationTokenIssueRequestV1))`
- [`allocationTokenIssueResultSignedMessage(body: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1622) → `Promise<Uint8Array<ArrayBufferLike>>`
  `TokenIssueResultSignedMessage = "p2party/allocation-token-issue-result-signature/v1" || H(Canonical(AllocationTokenIssueResultBodyV1))`
- [`appendSlotCoordinates(geometry: PublicProfileGeometry, sizeClassId: number, allocationOrdinal: number, objectOrdinalWithinAllocation: number)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L274) → `AppendSlotCoordinates`
  Where one admitted append lands, derived only from the signed lease ordinal and public profile geometry.
- [`bucketIsReadable(bucketWindow: bigint, currentWindow: bigint, carrierRetentionWindows: number)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L181) → `boolean`
  Retention is inclusive and has one wire meaning: a bucket finalized in window `w` stays readable through the END of `w + carrierRetentionWindows`, and may be deleted only at or after the start of the window after that.
- [`carrierObjectWireBytes(profile: DeliveryProfileV1, sizeClassId: number, profileHash: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L415) → `number`
  The exact wire length of one carrier object in this size class: the canonical `CarrierEnvelopeV1` encoding of a zeroed envelope whose ciphertext-and-tag body is the class's `fixedCarrierObjectBytes`. Building the envelope literally and delegating to `encodeCarrierEnvelope` means this never drifts from the wire codec, unlike a hand-maintained constant would.
- [`checkpointLeafEntries(geometry: PublicProfileGeometry, chunkHashBySizeClass: ReadonlyMap<number, readonly Uint8Array<ArrayBufferLike>[]>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L503) → `Promise<Uint8Array<ArrayBufferLike>[]>`
  The complete leaf sequence a checkpoint commits: every chunk of every size class, sorted by `(sizeClass, chunkIndex)`, including all-dummy windows.
- [`decodeAllocationTokenIssueRequestV1(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L331) → `AllocationTokenIssueRequestV1`
- [`decodeCanonicalStrict(descriptor: TypeDescriptor, bytes: Uint8Array<ArrayBufferLike>, path?: string)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/canonicalSchema.ts#L611) → `unknown`
  Decode, then prove the result re-encodes to the exact input bytes. Callers at a security boundary use this so a value that decodes but is not the unique encoding of itself can never be accepted.
- [`decodePublicAllocationLeaseBodyV1(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L247) → `PublicAllocationLeaseBodyV1`
- [`decodePublicAllocationLeaseV1(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L259) → `PublicAllocationLeaseV1`
- [`decodePublicAllocationRequestV1(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L367) → `PublicAllocationRequestV1`
- [`decodePublicAppendRequestV1(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L283) → `PublicAppendRequestV1`
- [`decodeStoreWitnessRecordV1(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L459) → `StoreWitnessRecordV1`
- [`deliveryProfileHash(profile: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L262) → `Promise<Uint8Array<ArrayBufferLike>>`
  `DeliveryProfileHash = H("p2party/delivery-profile/v1" || Canonical(DeliveryProfileV1))`
- [`descriptorHash(descriptor: StoreDescriptorV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L116) → `Promise<Uint8Array<ArrayBufferLike>>`
  `DescriptorHash = H("p2party/store-descriptor/v1" || Canonical(StoreDescriptorV1 without descriptorSignature))`
- [`encodeAllocationTokenIssueResultV1(value: AllocationTokenIssueResultV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L351) → `Uint8Array<ArrayBufferLike>`
- [`encodeCanonical(descriptor: TypeDescriptor, value: unknown, path?: string)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/canonicalSchema.ts#L462) → `Uint8Array<ArrayBufferLike>`
  The unique canonical encoding of `value` under `descriptor`.
- [`encodePrototypeStoreDescriptorDocumentV1(value: PrototypeStoreDescriptorDocumentV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L442) → `Uint8Array<ArrayBufferLike>`
- [`encodePublicAllocationLeaseBodyV1(value: PublicAllocationLeaseBodyV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L243) → `Uint8Array<ArrayBufferLike>`
- [`encodePublicAllocationLeaseV1(value: PublicAllocationLeaseV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L255) → `Uint8Array<ArrayBufferLike>`
- [`encodePublicAllocationResultV1(value: PublicAllocationResultV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L387) → `Uint8Array<ArrayBufferLike>`
- [`encodePublicAppendResultV1(value: PublicAppendResultV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L315) → `Uint8Array<ArrayBufferLike>`
- [`encodePublicChunkReadV1(value: PublicChunkReadV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L436) → `Uint8Array<ArrayBufferLike>`
- [`encodePublicStoreCheckpointReadV1(value: PublicStoreCheckpointReadV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L412) → `Uint8Array<ArrayBufferLike>`
- [`encodeStoreWitnessRecordV1(value: StoreWitnessRecordV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L455) → `Uint8Array<ArrayBufferLike>`
- [`encodeStoreWitnessRecordsV1(value: readonly StoreWitnessRecordV1[])`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L467) → `Uint8Array<ArrayBufferLike>`
- [`encodeWindowRead(answers: readonly Uint8Array<ArrayBufferLike>[])`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/windowRead.ts#L13) → `Uint8Array<ArrayBufferLike>`
- [`ingressWindow(deliveryWindowMs: bigint, nowMs: bigint)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L142) → `bigint`
  `IngressWindow(profile, now) = floor(now / profile.deliveryWindowMs)`
- [`ingressWindowStartMs(window: bigint, deliveryWindowMs: bigint)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L168) → `bigint`
  `IngressWindowStart(w) = checkedMultiply(w, deliveryWindowMs)`
- [`loadPrototypeCrypto(wasmBinary: ArrayBuffer)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/client.ts#L1351) → `Promise<LibCrypto>`
- [`profileFinalizedChunkCount(geometry: PublicProfileGeometry)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L349) → `number`
  `checkedSum(profile.sizeClasses[].publicChunksPerWindow)`
- [`profileGeometry(profile: DeliveryProfileV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L381) → `PublicProfileGeometry`
  The size-class geometry a profile fixes, projected for the public-window layer (`publicWindow.ts`), which never needs the full room-facing fields.
- [`prototypeStoreCompatibilityHash(deliveryProfileHashBytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1699) → `Promise<Uint8Array<ArrayBufferLike>>`
  `compatibilityHash = H("p2party/blind-store-prototype-v2/compatibility" || DeliveryProfileHash)`
- [`publicAllocationLeaseSignedMessage(body: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1578) → `Promise<Uint8Array<ArrayBufferLike>>`
  `AllocationLeaseSignedMessage = "p2party/public-allocation-lease-signature/v1" || H(Canonical(PublicAllocationLeaseBodyV1))`
- [`publicAllocationRequestHash(request: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1562) → `Promise<Uint8Array<ArrayBufferLike>>`
  `AllocationRequestHash = H("p2party/public-allocation-request/v1" || Canonical(PublicAllocationRequestV1))`
- [`publicAllocationStatusSignedMessage(body: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1594) → `Promise<Uint8Array<ArrayBufferLike>>`
  `AllocationStatusSignedMessage = "p2party/public-allocation-status-signature/v1" || H(Canonical(PublicAllocationStatusBodyV1))`
- [`publicAppendRequestHash(request: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1537) → `Promise<Uint8Array<ArrayBufferLike>>`
  `AppendRequestHash = H("p2party/public-append-request/v1" || Canonical(PublicAppendRequestV1))`
- [`publicAppendResultSignedMessage(body: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1550) → `Promise<Uint8Array<ArrayBufferLike>>`
  `AppendResultSignedMessage = "p2party/public-append-result/v1" || H(Canonical(PublicAppendResultBodyV1))`
- [`publicCheckpointStatusSigningHash(body: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1680) → `Promise<Uint8Array<ArrayBufferLike>>`
  `CheckpointStatusSigningHash = H("p2party/public-checkpoint-status/v1" || Canonical(PublicStoreCheckpointStatusBodyV1))`
- [`publicChunkHash(chunk: PublicChunkV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L215) → `Promise<Uint8Array<ArrayBufferLike>>`
  The identity of a signed chunk, which is what a checkpoint leaf commits.
- [`publicChunkSigningHash(body: PublicChunkBodyV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L204) → `Promise<Uint8Array<ArrayBufferLike>>`
  The transcript a store signs; the body only, never the signed form.
- [`publicChunkStatusSigningHash(body: unknown)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/derivations.ts#L1668) → `Promise<Uint8Array<ArrayBufferLike>>`
  `ChunkStatusSigningHash = H("p2party/public-chunk-status/v1" || Canonical(PublicChunkStatusBodyV1))`
- [`publicScanBytesPerStore(profile: DeliveryProfileV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L490) → `number`
  Fixed carrier-object downloads for one peer at one store, excluding HTTP and checkpoints.
- [`publicStoreCheckpointHash(checkpoint: PublicStoreCheckpointV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L235) → `Promise<Uint8Array<ArrayBufferLike>>`
- [`publicStoreCheckpointSigningHash(body: PublicStoreCheckpointBodyV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L225) → `Promise<Uint8Array<ArrayBufferLike>>`
- [`rfc9162MerkleTreeHash(entries: readonly Uint8Array<ArrayBufferLike>[])`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L392) → `Promise<Uint8Array<ArrayBufferLike>>`
  RFC 9162 Merkle Tree Hash over a nonempty entry sequence.
- [`runBlindRendezvousPrototype(options: PrototypeRunOptions)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/client.ts#L1435) → `Promise<PrototypeRun>`
  Compose one endpoint of the two-store rendezvous and start it.
- [`selectPrototypeDeliveryProfile(name?: string, windowMs?: bigint | undefined)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L517) → `DeliveryProfileV1`
  Select locally before deriving the expected signed descriptor compatibility hash.
- [`sha512Prefix32(input: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/wireCrypto.ts#L8) → `Promise<Uint8Array<ArrayBufferLike>>`
  Fixed-width commitments in this suite are the first 32 bytes of SHA-512.
- [`storeDescriptorSignedMessage(descriptor: StoreDescriptorV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L143) → `Promise<Uint8Array<ArrayBufferLike>>`
  `"p2party/store-descriptor-signature/v1" || DescriptorHash`
- [`storeFinalizationIntervalMs(profile: DeliveryProfileV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L505) → `number`
  Give the store at least two wake-up opportunities between finalization and the earliest scheduled read. The bound retains the recovery cadence of stores running the original four-second profile.
- [`storeId(storeIdentityEd25519Key: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L102) → `Promise<Uint8Array<ArrayBufferLike>>`
  `StoreId = H("p2party/store-id/v1" || storeIdentityEd25519Key)`
- [`storeRouteSignedMessage(route: StoreRouteV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L152) → `Promise<Uint8Array<ArrayBufferLike>>`
  `"p2party/store-route-signature/v1" || RouteId`
- [`validateDeliveryProfileGeometry(profile: DeliveryProfileV1)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L191) → `void`
  Every inequality from spec lines 5777-5825 ("For every size class, the profile is valid only if: ..."), plus the preamble at 5770-5774 pinning `sizeClasses` to exactly one class per `operationPayloadClass`. Throws `ProfileGeometryError` on the first violation found; a caller that wants every violation must fix and re-run.
- [`validateStoreDescriptor(descriptor: StoreDescriptorV1, atUnixMs: bigint, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L477) → `Promise<StoreValidity>`
  Compatibility wrapper for callers that validate descriptor activation.
- [`validateStoreRoute(route: StoreRouteV1, descriptor: StoreDescriptorV1, atUnixMs: bigint, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L484) → `Promise<StoreValidity>`
  Compatibility wrapper for callers that validate route activation.

### Classes

- [`CanonicalSchemaError`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/canonicalSchema.ts#L59)
- [`PrototypeStoreClient`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeClient.ts#L1569)
  - `issueToken(targetWindow: bigint)` → `Promise<boolean>`
  - `allocate(targetWindow: bigint, allocationKey: { publicKey: Uint8Array; secretKey: Uint8Array; })` → `Promise<PublicAllocationLeaseV1 | null>`
  - `append(window: bigint, sizeClass: number, exactFixedObject: Uint8Array<ArrayBufferLike>, admission: PublicAppendAdmissionV1 | null)` → `Promise<PublicAppendResultV1 | null>`
  - `recordReceipt(receipt: AppendReceipt)` → `void`
  - `scanWindow(window: bigint)` → `Promise<WindowScan>`
  - `checkpointHashFor(window: bigint)` → `Uint8Array<ArrayBufferLike> | null`
  - `postWitness(record: StoreWitnessRecordV1)` → `Promise<boolean>`
  - `readWitnesses(window: bigint)` → `Promise<readonly StoreWitnessRecordV1[]>`

### Values

- [`DEFAULT_BLIND_SESSION_POLICY_V1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/roomPolicyV4.ts#L155)
  The nested session policy of the byte-frozen blind default: the existing canonical v1 default (revision 0, no PIN, ML-KEM-768, immediate cover) with only `rendezvousMode` changed to `blind-meeting-point`.
- [`PROTOTYPE_ANY_VERSION_PATH`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L89)
  A path of some version of this family, ours or not: the descriptor path or anything under a route prefix. The store answers the ones that are not its own with a version refusal instead of a 404.
- [`PROTOTYPE_ROUTE_PREFIX`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L78)
- [`PROTOTYPE_STORE_ADMISSION_TOKEN_BYTES`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/constants.ts#L64)
- [`PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/constants.ts#L75)
- [`PROTOTYPE_STORE_MEDIA_TYPES`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeRoutes.ts#L39)
  One media type per wire type, exported so the client adapter names the same strings this handler requires rather than repeating the literals.
- [`PROTOTYPE_STORE_MIN_RETENTION_WINDOWS`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/constants.ts#L60)
- [`PROTOTYPE_STORE_PROTOCOL`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L77)
  The prototype store protocol's version, and every string the two halves exchange that names it: the `x-p2party-store` header on every answer, the route prefix, the descriptor path, the media types, and the domain of the descriptor's compatibility hash (`prototypeStoreCompatibilityHash`).
- [`PROTOTYPE_STORE_ROUTES`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeRoutes.ts#L23)
- [`VERSION`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/version.ts#L4)
  This package's version, as its package.json gives it.
- [`WINDOW_READ_HEADER`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/windowRead.ts#L9)
  Transport envelope only. Each element is still verified under its original signed wire schema.
- [`ZERO32`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L116)
- [`publicChunkV1Schema`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/schemas.ts#L736)
- [`publicStoreCheckpointV1Schema`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/schemas.ts#L756)

### Types

- [`AllocationTokenIssueRequestV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L108)
- [`AllocationTokenIssueResultV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L135)
  The signature wraps the union body; `body` is exactly what is signed.
- [`DeliveryProfileV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L37)
- [`DeliverySizeClassV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L29)
- [`PrototypeDeliveryProfileName`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/profile.ts#L483)
- [`PrototypeRun`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/client.ts#L333)
  - `waitForPhase(phase: PairDriverPhase, timeoutMs: number)` → `Promise<void>`
  - `sendMessage(bytes: Uint8Array<ArrayBufferLike>, timeoutMs: number)` → `Promise<void>`
  - `recvMessage(timeoutMs: number)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `auditSecrets()` → `PrototypeRunAudit`
  - `storeTopology()` → `StoreTopology`
  - `faults()` → `readonly StoreFaultRecord[]`
  - `stop()` → `Promise<PrototypeStopOutcome>`
- [`PrototypeStoreDescriptorDocumentV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L226)
- [`PublicAllocationLeaseBodyV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L55)
- [`PublicAllocationLeaseV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L65)
- [`PublicAllocationRequestV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L140)
- [`PublicAllocationResultV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L165)
- [`PublicAllocationStatusBodyV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L151)
- [`PublicAllocationStatusKindV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L148)
- [`PublicAppendRequestV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L76)
- [`PublicAppendResultBodyV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L92)
- [`PublicAppendResultV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L104)
- [`PublicAppendStatusV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L84)
- [`PublicBucketV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L46)
- [`PublicChunkBodyV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L52)
- [`PublicChunkReadV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L218)
- [`PublicChunkStatusKindV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L204)
  `out-of-range`: the window is outside what the store keeps. `no-such-chunk`: the coordinates name no chunk any window of this store can hold.
- [`PublicChunkV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L60)
- [`PublicProfileGeometry`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L93)
  The size-class geometry a profile fixes; the subset this module needs.
- [`PublicStoreCheckpointBodyV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L62)
- [`PublicStoreCheckpointReadV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L188)
- [`PublicStoreCheckpointStatusKindV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L173)
- [`PublicStoreCheckpointV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/publicWindow.ts#L74)
- [`StoreDescriptorV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L38)
- [`StoreRouteV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeDescriptor.ts#L58)
- [`StoreWitnessRecordV1`](https://github.com/p2party/p2party-js/blob/rendezvous-v0.1.0/packages/rendezvous/src/storeWire.ts#L231)
