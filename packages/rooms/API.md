# @p2party/rooms API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/rooms`

### Functions

- [`activateHosted(key: string, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L392) → `Promise<{ remainingMs: number; contactedStores: string[]; tickets: [string, string]; }>`
- [`activateOperator(store: string, seat: string, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L405) → `Promise<{ remainingMs: number; contactedStore: string; ticket: string; }>`
- [`admissionCharged(cause: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/admissionLanes.ts#L22) → `boolean`
  An admission that ended this way held the room up: it is charged.
- [`admissionPrekey(module: GroupEnvelopeModule, options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L293) → `Promise<AdmissionPrekey>`
- [`admitThroughCarrier(carrier: IntroductionCarrier, request: DoorRequest, options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L692) → `Promise<void>`
  The coordinator's side of a door session: the shared exchange (linkExchange.ts offerLink), with the arrival's half sealed to a one-time prekey, and a successor's proof when the arrival names an earlier coordinator.
- [`answerLink(carrier: IntroductionCarrier, options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L361) → `Promise<{ group: JoiningGroup; invite: DynamicGroupInvite; }>`
  The newcomer's side: it answers the coordinator it knows, or a successor the room proved inside the door, sends its candidates as they are found and applies the coordinator's. Resolves once the room certified this browser, or, for a returning member, once the coordinator said so.
- [`applyRollingCertificate(view, certificate: RollingCertificate, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1423)
- [`assertRole(role: VolunteerRole)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L79) → `void`
- [`assertRollingView(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L87) → `void`
- [`authorizeRollingJoin(view, candidate: Readonly<{ identity: string; fingerprint: string; name?: string; }>, hostSigner: RollingSigner, door?: number | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L303) → `Promise<RollingGrant>`
- [`beginConnectionTimeline(kind?: InvitationKind | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L134)
- [`beginRollingCertificate(view, proposal: unknown, delegation?: unknown, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1293) → `Promise<RollingCertificateVerifier>`
  Consume one vote at a time. Space grows only with verified, distinct voters from the already-established roster. No peer-declared total drives allocation.
- [`bind(signer: RollingSigner, anchor: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L156) → `LocalJournal`
- [`blindChatMBPerMinute(invite: Pick<BlindChatInvite, "origins" | "windowMs">)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L35) → `number`
- [`blindInviteLink(invite: BlindChatInvite, site: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L80) → `string`
- [`blindSecretBytes(key: string, byteLength?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L28) → `Uint8Array<ArrayBuffer>`
- [`blindStoreOrigins(a: string, b: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L60) → `[string, string]`
- [`bookOperators(pair: OperatorPair, key: string, claim: string, signal: AbortSignal, waiting?: (() => void) | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/operatorBooking.ts#L69) → `Promise<{ host: Pair; guest: Pair; }>`
- [`cacheCheckedOperators(entries: readonly ServerDescriptor[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L213) → `void`
- [`cachedLookupDirectory()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L210) → `Promise<ServerDescriptor[]>`
- [`certificateFingerprint(sdp: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L129) → `string`
- [`certificatePin(certificate: RTCCertificate)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L278) → `Promise<string>`
- [`certifyRollingChange(view, proposal: RollingProposal, votes: readonly RollingVote[], delegation?)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1414) → `Promise<RollingCertificate>`
- [`changeRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L387) → `RollingChange`
- [`channelCarrier(channel: DoorChannel, first?: Uint8Array<ArrayBufferLike> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L158) → `IntroductionCarrier`
  The door session as a carrier. The offer and the answer travel in uniform cells; candidates, the outcome and the pieces of a proof as short unpadded records. A message that arrived with the holder's hello comes first.
- [`checkDirect(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupPaths.ts#L30) → `Promise<DirectConsent>`
- [`checkLookupOrigin(origin: string, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L237) → `Promise<ServerDescriptor>`
  Only explicitly checked origins are cached. Signed peer suggestions are never contacted or promoted into verified entries by this operation.
- [`checkRollingContext(view, raw: Record<string, unknown>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L106) → `Readonly<{ roomId: string; anchor: string; epoch: number; head: string; }>`
- [`checkRollingLossEvidence(view, voter: string, target: string, challenge: RollingProbe, evidence: readonly RollingLoss[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L295) → `Promise<void>`
  A ballot still needs the old and new majorities. Indirect evidence can justify only this local voter's choice about this one ordinary member.
- [`checkoutKey()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L14) → `string`
- [`chunkLeaf(salt: Uint8Array<ArrayBufferLike>, index: number, chunk: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L57) → `Promise<Uint8Array<ArrayBuffer>>`
  A salted leaf: SHA-512(0x00 ‖ salt ‖ u64(index) ‖ chunk).
- [`cleanRoomFiles(room: string, keep: ReadonlySet<string>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L719) → `Promise<void>`
  Remove what a room left in the origin-private file system: every file of its directory but those still being received (`keep`), and the files an older release wrote at the top of the directory.
- [`configureRoom(next: RoomEnvironment)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L123) → `void`
  Set or replace parts of the room's environment. Later calls merge.
- [`confirmRoomLookup(selected: LookupHint, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L247) → `Promise<void>`
- [`confirmedIntroductionUrls(preview: IntroductionLookup, contactedStores: readonly string[], signal: AbortSignal, verifiedPair?: readonly ServerDescriptor[] | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L342) → `Promise<string[]>`
  Only called after a successful introduction request, with the actual store origins this browser used. A signature authenticates the role declaration. The pre-disclosed endpoint or the operator's own host limits its destination.
- [`connectBlindPeer(options: Options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindConnection.ts#L39) → `Promise<BrowserPeer>`
  Both blind chat and private groups use the same booking, encrypted discovery, live certificate check, suite policy and cover-traffic deadline.
- [`connectionAttempt()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L103)
  One source may sample a running phase repeatedly. A second peer connection gets its own rows, even when both connections gather candidates at once.
- [`consentedLookupUrls(agreed: IntroductionLookup, entries)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L325) → `string[]`
  The lookup server the person agreed to use after an introduction (introductionLookupConsent), among signed directory entries: of an entry whose operator is the one agreed to, the URL agreed to, or without one a lookup at that operator's own hosts. At most one. A room gives it the entries of the operators this browser contacted for it (`confirmContactedLookup`).
- [`createDynamicGroup(options: DynamicGroupOptions)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L648) → `Promise<DynamicGroup>`
- [`createGroupEnvelopes(scope: GroupEnvelopeScope, options?: SessionCryptoOptions | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopes.ts#L1109) → `Promise<GroupEnvelopes>`
  End-to-end envelopes for peer-hosted groups: a fresh X25519 + ML-KEM-1024 + HQC-5 secret per message and recipient, under single-use prekeys each member advertises in batches signed with its certified group identity.
- [`createOneRoomDoor(options?: { wasmBinary?: ArrayBuffer | Uint8Array; } | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/oneRoomKeys.ts#L197)
  Fresh words for a door that is turned on: a generated two-word name and a generated four-word PIN, 66 bits in all. A door never takes words a person chose: the locator is an offline verifier for the operator that sees it, so the words must be as strong as the generator makes them (docs/one-room.md, "What the locator gives away").
- [`createRollingGenesis(roomId: string, founder: Readonly<{ identity: string; fingerprint: string; name?: string; }>, signer: RollingSigner, retainSeats?: boolean, door?)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L172) → `Promise<RollingChain>`
- [`createRollingSigner(identity: Identity | { contact: ContactSigningKey; })`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L73) → `Promise<RollingSigner>`
  Reuse the fresh SDK channel identity in a nonextractable native signing key.
- [`createRollingVoter(signer: RollingSigner)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L845) → `RollingVoter`
- [`createTextBoard(origin: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/textBoard.ts#L138) → `Required<TextBoard>`
- [`createVolunteerEndpoint(options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L296) → `Promise<VolunteerEndpoint>`
- [`createVolunteerRelay(options?)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L135) → `VolunteerRelay`
- [`currentJournal(signer: RollingSigner, view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L165) → `LocalJournal`
- [`dailyAllowanceReset(error: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L196) → `number | undefined`
- [`deadline(expiresAt?: number | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L88) → `number`
- [`decodeGroupFrame(data: Uint8Array<ArrayBuffer>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L50) → `DynamicFrame`
- [`decodePrivateFields(input: string, prefix: string, maxLength: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateInviteFields.ts#L14) → `unknown[]`
- [`defaultSigningAlgorithm()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/signing.ts#L17) → `IdentitySigningSuite`
- [`deferred()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L140) → `{ promise: Promise<T>; resolve: (value: T) => void; }`
- [`deriveLinkDoor(secret: string, issuer: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L61) → `Promise<LinkDoor>`
  Derive a link's door from the link's secret (unpadded base64url of 32 bytes). With `HKDF-SHA-512(secret, salt = "p2party/link-door/v1", info)`: info `capability` gives the 32 bytes the locator is made from, as a typed door's capability is; `pin` the door session's secret; `door-key` the seed of the Ed25519 key that proves the holder to the signaling server and signs its hello. `issuer` is the coordinator the link names.
- [`deriveOneRoomDoor(roomName: string, roomPin: string, options?: { wasmBinary?: ArrayBuffer | Uint8Array; } | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/oneRoomKeys.ts#L171) → `Promise<OneRoomDoorKeys>`
  Derive the door's keys from two words and the four (or five) PIN words.
- [`discoveryProblem(scanned: number, missed: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L195) → `"slow" | "missing"`
- [`doorAttested(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L58) → `boolean`
  A head has a door members attest for: the typed door while it is current, or the door of its certified invitation link.
- [`doorChannelId(origin: string, locator: string, knockId: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L142) → `Uint8Array<ArrayBuffer>`
  The `channelId` of a door session.
- [`doorCurrent(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L54) → `boolean`
  A head's door admits newcomers: it is on, and nobody that knew its words left for good since it opened.
- [`doorFields(d)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L95) → `(string | number)[]`
- [`doorHolders(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1472) → `string[]`
  Members who may hold the door (spec section 4.2): the member that turned it on, and members that came in through it at this epoch. All of them have contacted the door's operator already. A private member is never eligible. Paused seats stay eligible for when they return.
- [`doorOpenProofBytes(host: string, challengeId: string, locator: string, requestId: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L129) → `Uint8Array<ArrayBuffer>`
  What `doorOpen.proof` signs (server src/door/protocol.ts doorOpenProof).
- [`doorQuorum(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L75) → `number`
  Signatures an attestation needs at a head: half its members, rounded up.
- [`doorRank(anchor: string, epoch: number, identity: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L163) → `Promise<string>`
  The holder ranking of one member at one door epoch.
- [`doorRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L56)
- [`doorRequest(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L115) → `DoorRequest`
  Read an untrusted door request, strictly.
- [`doorSocketUrl(signalUrl: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L150) → `string`
  The door socket for a signal-role URL. The server speaks protocol 8 on every socket, so the URL carries no query.
- [`dropRoomFiles(room: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L751) → `Promise<void>`
  Remove a room's directory of received files, when the room retires.
- [`enabledSigningAlgorithms()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/signing.ts#L15) → `IdentitySigningSuite[]`
  The configured policy's signing algorithms, in the SDK's suite order.
- [`encodeGroupFrame(frame: DynamicFrame)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L36) → `Uint8Array<ArrayBuffer>`
- [`encodePrivateFields(prefix: string, fields: unknown[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateInviteFields.ts#L5) → `string`
- [`enterGroup(options: Meet)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L605) → `Promise<void>`
- [`enterThroughDoor(options: DoorArrival)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L1197) → `Promise<DoorEntry>`
  Join a room through a door: by its words and PIN, or by the door of an invitation link. Derive the door's keys, rank instances with pickForRoom, knock at the top three, run the PIN session, and let the coordinator admit this browser. Once the certified chain shows the admission through this door, the knock ends and the socket closes.
- [`envelopeControlBytes(anchor: string, policy: string, c: EnvelopeControl, body?: Uint8Array<ArrayBufferLike> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L173) → `Promise<Uint8Array<ArrayBuffer>>`
  Every field that changes pair state is signed, bound to the group and its policy, with the SHA-512 of an advertisement's batch. A relay that rewrites any of them is rejected.
- [`envelopeKeyBytes(anchor: string, policy: string, member: string, instance: string, key: string, notAfter: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L124) → `Uint8Array<ArrayBuffer>`
  What a member's certified group identity signs once per page instance: the delegated ML-DSA-65 key (its signing identity commits to the suite and the SHA-512 of the complete public key) and its not-after time.
- [`exact(value: unknown, allowed: string[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L221) → `Record<string, unknown>`
- [`exchangeMessage(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L64) → `Uint8Array<ArrayBuffer>`
  A JSON message of the exchange.
- [`expiredGroupEntry(entry: GroupEntry)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L141) → `boolean`
- [`exportDoorKey(key: DoorSigningKey)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L86) → `Promise<string>`
  The door key's secret as it travels to an eligible holder: its JWK seed.
- [`fileLevels(file: Blob, manifest: FileManifest)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L213) → `Promise<Uint8Array<ArrayBufferLike>[][]>`
  Rebuild the levels of a prepared file, as after a reload.
- [`fileReceiptBytes(anchor: string, manifest: Pick<FileManifest, "author" | "file" | "root">, recipient: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L299) → `Uint8Array<ArrayBuffer>`
  A recipient's signed receipt of a whole file.
- [`fileStoreId(author: string, file: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L572) → `Promise<string>`
  A file's address in this recipient's stores: one per author and file id, so no member can take another's file over by naming its id.
- [`fingerprint(description: VolunteerDescription, type: "answer" | "offer")`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L110) → `string`
- [`finishGroupOpening(key: string, claim: string, signal: AbortSignal, origin?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L341) → `Promise<void>`
- [`finishOperatorBooking(pair: OperatorPair, key: string, claim: string, count?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/operatorBooking.ts#L44) → `Promise<void>`
- [`forwardAdmission(carrier: IntroductionCarrier, link: LinkCarrier, request: DoorRequest, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L922) → `Promise<void>`
  Relay a door session to the coordinator and back. The holder reads the arrival's request and the coordinator's offer, which it signs its hello over; everything after is sealed between the two, so it learns no description, no candidate and no outcome. The relay ends when the coordinator closes its end, or with the arrival's knock.
- [`foundingDoor(founder: string, locatorCommitment: string, doorKey: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L158)
  The door a founder turns on at Create: epoch 1, by the founder.
- [`freshGroupIdentity(wasmBinary: ArrayBuffer | Uint8Array<ArrayBufferLike>, selected?: IdentitySigningSuite | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupSigningIdentity.ts#L38) → `Promise<GroupIdentity>`
- [`gatherLinkCandidates(pc: RTCPeerConnection, signal: AbortSignal, gatherMs?: number | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L240) → `Promise<void>`
- [`genesisRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L267) → `RollingGenesis`
- [`grantFields(g: Omit<RollingGrant, "signature">)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L358) → `(string | number | string[])[]`
- [`grantRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L323) → `RollingGrant`
- [`groupEntryLink(e: GroupEntry)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L155) → `string`
- [`groupFrameBudget(members: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L109) → `number`
- [`groupIdentityId(identity: GroupIdentity)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupSigningIdentity.ts#L57) → `string`
- [`groupLookupBinding(entry: GroupEntry)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L313) → `string[]`
  Host checkpoint copies of one-use invitations omit the bearer signing seed.
- [`groupOpeningStatus(key: string, signal: AbortSignal, wait?: boolean, origin?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L318) → `Promise<"ready" | "closed" | "waiting">`
- [`groupOpenings(entry: Pick<GroupEntry, "key" | "secret" | "service">, membersOnly?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupOpenings.ts#L26)
- [`groupPayload(sequence: bigint, body?: Uint8Array<ArrayBufferLike> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupDelivery.ts#L25) → `Uint8Array<ArrayBuffer>`
- [`groupPeerAuthentication(identity: GroupIdentity, peerId: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupSigningIdentity.ts#L69)
- [`groupPieces(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L113) → `Generator<Uint8Array<ArrayBuffer>, void, unknown>`
- [`groupPolicyDigest(policy?: Readonly<{ envelope: typeof GROUP_ENVELOPE_SUITE; hop: typeof GROUP_HOP_SUITE; }>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L46) → `Promise<Uint8Array<ArrayBuffer>>`
  SHA-512 of the canonical policy encoding, as bound into every envelope.
- [`groupSequence(body: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupDelivery.ts#L31) → `bigint`
- [`history(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L70) → `History`
- [`historyPage(chain: RollingChain, frame: DynamicFrame)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupHistory.ts#L12) → `DynamicFrame | undefined`
  Pull one bounded page from the exact predecessor held by the receiver.
- [`holdDoorSession(knock: DoorKnock, options: DoorSessionOptions & { refusals: DoorRefusals; })`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L401) → `Promise<DoorChannel | undefined>`
  The holder's side of a knock: turn it away as `busy` when the door's window is full or two knocks are already in flight, run the PIN session, and end the knock as `refused` when it did not confirm. Resolves to the channel, or undefined when the knock was turned away.
- [`hostedStores()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L9) → `[string, string]`
  The hosted introduction service's two stores, from the configured pilot.
- [`iceConfig(urls: readonly string[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/defaults.ts#L18) → `RTCConfiguration`
  The ICE servers of a lookup list, or none.
- [`iceUrlHost(url: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L174) → `string | undefined`
  The host of a STUN or TURN URL, lowercase, without IPv6 brackets.
- [`importDoorKey(publicKey: string, seed: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L89) → `Promise<DoorSigningKey>`
- [`inspectRollingReceipt(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L285) → `Promise<RollingReceipt>`
  An intermediary may authenticate a receipt for forwarding. A sender uses verifyRollingReceipt to match the exact outstanding message and recipient.
- [`instanceTime(instance: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L117) → `number`
- [`introducedLookupUrls(preview: IntroductionLookup, entry: ServerDescriptor)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L305) → `string[]`
  A checked directory can contain several services. Match the authority and the particular store used for admission before accepting any lookup address.
- [`introductionCommitment(contact: GroupIntroductionContact)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L388) → `Promise<string>`
- [`introductionContact(entry: GroupEntry, hostSeat?: string | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L373) → `GroupIntroductionContact`
- [`introductionLifecycle(options: VolunteerOptions, end: () => void)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L76)
- [`introductionLookup(service?: BlindService | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionLookup.ts#L26) → `IntroductionLookup | undefined`
- [`introductionLookupConsent(operator: IntroductionLookup)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionLookup.ts#L43) → `string`
- [`isBlindInvite(hash: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatRoute.ts#L7) → `boolean`
- [`isDoorLocator(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L60) → `boolean`
- [`isGroupIdentity(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L22) → `boolean`
- [`isPrivateGroupInviteFragment(hash: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L57) → `boolean`
- [`isRetiredBlindInvite(hash: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatRoute.ts#L4) → `boolean`
- [`isRetiredRoomLink(input: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L37) → `boolean`
  Whether a pasted or opened link, a fragment (`#…`) or a bare code names a room this release no longer opens. A link counts on any page of the room's origin. Nothing is decoded or contacted.
- [`isRollingDigest(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupProtocol.ts#L6) → `boolean`
- [`isRollingInvite(input: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L66) → `boolean`
- [`isSignature(proof: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L24) → `boolean`
- [`isVolunteerInviteFragment(hash: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L7) → `boolean`
- [`joinByLink(options: LinkArrival)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomEntry.ts#L90) → `Promise<LinkJoin>`
- [`joinThroughCarrier(carrier: IntroductionCarrier, options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L786) → `Promise<{ group: JoiningGroup; invite: DynamicGroupInvite; }>`
  The arrival's side of a door session: the shared exchange (linkExchange.ts answerLink), with its half sealed to the coordinator.
- [`keyedChunks(storeId: string, storage?: FileStorage | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L583) → `ChunkStore`
  Chunks in the room's reload store, or in memory without one.
- [`limitBytes(value?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L83) → `number`
- [`linkDoorInstances(entry: IntroducedBy, directory: readonly Instance[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L168) → `Instance[]`
  Where a link's door is held: the signal instances of the operator that runs the link's introductions, found in the signed directory by that operator's key. An invitation that names operators names the first one's key; one that uses stores names their origin, and the directory entry at that origin names the key. No such entry: the link has no door.
- [`linkDoorOrigin(entry: IntroducedBy)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L153) → `string | undefined`
  The origin an invitation names for the operator that holds its door: the first operator's, or that of the stores it uses (its first custom store, or the hosted stores). Every member that knows the invitation keeps that operator out of its lookup servers from the invitation alone (R1), before or without the signed directory.
- [`listenForGuest(options: Meet)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L543) → `Promise<void>`
  Blind discovery introduces exactly one pair. Carry the established group's existing, certificate-pinned invitation and reply over that private channel.
- [`loadRoomDirectory(origins: readonly string[], signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L171) → `Promise<ServerDescriptor[]>`
  Fetch signed directory entries with the same Ed25519 support as room admission.
- [`localEpochCursor(identity: string, view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L183) → `{ epoch: number; head: string; } | undefined`
  Equivalent verified transcripts with different vote subsets share the same local epoch cursor. Advancing the signer drops the old cursor.
- [`lookupConsent(hint: LookupHint)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L83) → `string[]`
- [`lookupFields(hint: LookupHint)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L148) → `string[]`
- [`lookupPolicyFields(policy: RoomLookupPolicy)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L94) → `(string | (string | string[])[] | (string | null)[][])[]`
- [`makeBlindInvite(a: string, b: string, windowMs: number, secret: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L66) → `BlindChatInvite`
- [`meetGroup({ group, entry, host, lookup, lookupUrls = [], signal, onStep, reconnect, roomReturn = false, membersOnly = false, onAcceptingAnswer, onAdmitted, opening, hostSeat, reserve = !host, }: Meet)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L642) → `Promise<void>`
- [`memberDigest(anchor: string, identity: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L103) → `Promise<MemberDigest>`
  SHA-512 digest identifying a member inside one group.
- [`memberFields(m: Readonly<{ identity: string; fingerprint: string; name?: string; }>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L259) → `string[]`
- [`memoryCarriers()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L96) → `[IntroductionCarrier, IntroductionCarrier]`
  A carrier made of two in-memory queues, for tests and local handoffs.
- [`memorySeat(wasmBinary?: ArrayBuffer | Uint8Array<ArrayBufferLike> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/joinSeat.ts#L38) → `JoinSeat & { wipe(): void; }`
  A seat kept in memory, made at its first use.
- [`merkleLevels(leaves: Uint8Array<ArrayBufferLike>[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L63) → `Promise<Uint8Array<ArrayBufferLike>[][]>`
  Every level of the tree, leaves first; an odd last node moves up as is.
- [`merkleProof(levels: Uint8Array<ArrayBufferLike>[][], index: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L78) → `Uint8Array<ArrayBufferLike>[]`
  The siblings of leaf `index`, bottom up, skipping levels where it has none.
- [`messagePolicyFields(p: Readonly<{ envelope: typeof GROUP_ENVELOPE_SUITE; hop: typeof GROUP_HOP_SUITE; }>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L40) → `string[]`
  Ordered fields only: no object-key order enters the anchor or digest.
- [`messagePolicyRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L24) → `Readonly<{ envelope: typeof GROUP_ENVELOPE_SUITE; hop: typeof GROUP_HOP_SUITE; }>`
- [`namedRelayProblems()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L63) → `ReadonlyMap<string, RelayProblem>`
- [`nativeContactProvider()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/signing.ts#L28) → `Promise<ContactSignatureProvider>`
  The application's native ML-DSA and SLH-DSA signer.
- [`needsPublicCandidate(sdp: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L157) → `boolean`
  A local IPv6 candidate cannot reach an IPv4-only guest. When lookup is allowed, skip it only once the description offers a usable IPv4 path.
- [`newDoorSigningKey()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L72) → `Promise<DoorSigningKey>`
  A fresh Ed25519 key, for a socket's login or for a door.
- [`newDynamicGroupId()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L609) → `string`
- [`newGroupEntry(groupId: string, coordinator: string, recovery: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L143) → `GroupEntry`
- [`newLinkCertificate()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/joinSeat.ts#L31) → `Promise<RTCCertificate>`
  The certificate of a member's links: its pin is part of the member's card, so it lives as long as the identity.
- [`nextDoor(view, door)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L500)
  A change of the room's door (spec section 4.1): the epoch rises by one, an open door names a key, a commitment and a current member that opened it, and only an open door can be closed. Turning an open door on again rotates its words and key.
- [`nextMessage(carrier: IntroductionCarrier, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L78) → `Promise<Uint8Array<ArrayBufferLike>>`
  The next message of a carrier, or an error once it has none.
- [`observeRollingView(signer: RollingSigner, view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L194) → `void`
  Install the verified head before processing further control messages. This also fences an old coordinator if it never voted for its own retirement.
- [`offerDirect(view, signer: RollingSigner)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupPaths.ts#L18) → `Promise<DirectConsent>`
- [`offerLink(carrier: IntroductionCarrier, options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L228) → `Promise<void>`
  The coordinator's side: its offer at once, its candidates as they are found, the newcomer's answer and candidates, and the outcome once the room certified the newcomer.
- [`offersPaidIntroductions(signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L132) → `Promise<boolean>`
  Invoked when the visitor opens the operator’s terms. Never send a checkout key.
- [`onRoomConfigured(listener: () => void)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L130) → `void`
  Run now and after every {@link configureRoom}: for settings a module hands on to another layer, such as the crypto policy's signing suites.
- [`oneRoomLocator(capability: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/oneRoomKeys.ts#L149) → `Promise<string>`
  The door's locator for a capability (64 lowercase hex).
- [`oneRoomLocatorCommitment(locator: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/oneRoomKeys.ts#L158) → `Promise<string>`
  What a certified door record commits to: the hash of the locator.
- [`openConnectionInvitation(kind: InvitationKind)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L130) → `void`
- [`openDoorSession(knock: DoorKnock, options: DoorSessionOptions)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L181) → `Promise<DoorChannel>`
  Run the PIN session on a knock. Rejects when the handshake fails: a wrong PIN, a broken frame or the knock ending. The holder ends the knock as `refused` itself; see {@link holdDoorSession}.
- [`openingOccupied(e: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L313) → `boolean`
- [`operatorAccess(pair: OperatorPair, seats: Pair, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/operatorBooking.ts#L115) → `Promise<{ tickets: Pair; contactedStores: string[]; remainingMs: number; }>`
- [`operatorBearers(pair: OperatorPair, root: string, purpose: "claim" | "checkout")`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/operatorBooking.ts#L15) → `Promise<Pair>`
  Only this operator receives the corresponding bearer. The invitation's source secrets never go into a reservation, even when both services keep request logs.
- [`operatorConsent(pair: OperatorPair)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L56) → `string`
- [`operatorFields({ name, origin, key, store, lookup, }: IntroductionOperator)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L15) → `string[]`
- [`operatorHosts(instance: DoorInstance)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L181) → `string[]`
  Hosts an operator's descriptor names: signaling, lookup and relay.
- [`operatorName(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomOptions.ts#L23) → `boolean`
- [`operatorOrigin(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomOptions.ts#L17) → `boolean`
- [`operatorSeats(pair: OperatorPair, key: string, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/operatorBooking.ts#L104) → `Promise<{ host: Pair; guest: Pair; }>`
- [`opfsChunks(room: string, storeId: string, chunkBytes: number, extent: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L642) → `Promise<ChunkStore | undefined>`
  Chunks written at their offsets into the origin-private file system, under the room's own directory. One writable stays open per file and is committed whenever the bytes written since the last commit reach half of what is committed (at least 8 MiB): reopening a writable copies the file, so committing every chunk would cost the square of the file's size.
- [`opposite(role: VolunteerRole)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L76) → `VolunteerRole`
- [`packChunk(proof: readonly Uint8Array<ArrayBufferLike>[], chunk: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L115) → `Uint8Array<ArrayBuffer>`
  What a chunk's sealed body holds: its Merkle path, then its bytes.
- [`packControl(signature: string, certificate: string | undefined, body?: Uint8Array<ArrayBufferLike> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L203) → `Uint8Array<ArrayBuffer>`
  A control record's binary part: its signature by the delegated key, the certificate's signature when it travels, then an advertisement's batch. Signatures travel as bytes, not hex, so a refill costs little beside its prekeys.
- [`packParts(header: { [key: string]: unknown; kind: string; bytes?: never; }, parts: readonly SealedPart[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L328) → `DynamicFrame`
  A record with one part per recipient: the header lists each part's recipient, envelope and sizes; the bytes hold each capsule and body.
- [`packSignedText(signed: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L1041) → `Uint8Array<ArrayBuffer>`
  The sealed plaintext of a text: the author's signed record.
- [`packSuccessorProof(chain: RollingChain, fresh: readonly DoorFreshness[] | undefined, known: { head: string; stored: boolean; quorum?: number; }, limit?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L195) → `Promise<Uint8Array<ArrayBuffer> | undefined>`
  The proof a coordinator shows an arrival that names an earlier coordinator: the certified changes since the head the arrival holds, and members' signatures that the head they reach is current. Raw DEFLATE of the JSON `{genesis? | start?, certificates, fresh}`; undefined when it is larger than a door carries, when nobody signed the head recently, or when this chain never passed through `known.head`.
- [`packet(tag: number, payload?: Uint8Array<ArrayBufferLike> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L206) → `Uint8Array<ArrayBuffer>`
- [`pauseGrounds(input)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupFailure.ts#L267) → `{ disconnectedMember: string; } | { observedDisconnect: RollingDisconnect; } | undefined`
  What a voter may cite to pause `departed`'s seat. `ownLoss`: this voter's own authenticated direct link to it dropped involuntarily, past the grace period. `observation`: a disconnect signed for this head by a member that had a direct link, verified by the caller. A voter that still reaches the member, or whose probe was answered, never pauses it. A probe that went unanswered or was inconclusive is never a reason on its own.
- [`peerAborted(error: Pick<RTCError, "message" | "errorDetail" | "sctpCauseCode"> | null | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L273) → `boolean`
  A tab closing or reloading aborts its SCTP association (User-Initiated Abort, cause 12). Chromium reports the cause code. Firefox and WebKit leave it null and carry the cause only in the message.
- [`peerInviteFragment(input: string, path?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L88) → `string | undefined`
  Route the invite locally. The individual decoders validate its contents. A link may open on the origin's root, the form rooms sign, or on `path`, the page an application opens rooms on (for example `/r/`).
- [`positionFields(p: Position)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L322) → `(string | number)[]`
- [`prepareFile(file: Blob & { name?: string; type?: string; }, context: { anchor: string; head: string; epoch: number; author: string; }, signer: RollingSigner, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L169) → `Promise<{ manifest: FileManifest; levels: Uint8Array[][]; }>`
  Read a file's chunks once: their leaves, root and the signed manifest.
- [`previewIntroductionLookup(config: PrivateOptions, policy: RoomLookupPolicy)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L285) → `IntroductionLookup | undefined`
- [`privateGroupBinding(roster: Readonly<Record<"host" | "guest1" | "guest2", Readonly<PrivateGroupContact>>>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L81) → `Uint8Array<ArrayBuffer>`
- [`privateGroupInviteFragment(input: string, path?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L123) → `string | undefined`
- [`privateGroupRoster(own: PrivateGroupContact, cards: readonly PrivateGroupContact[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L50) → `Readonly<Record<"host" | "guest1" | "guest2", Readonly<PrivateGroupContact>>>`
- [`privateGroupServers(options: PrivateOptions)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L78) → `string[]`
- [`problemOf(error: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L181)
  The code of any failure. An error the room did not raise itself (a browser's, the introduction module's, a programming error) maps to a general code: its own text never reaches a person.
- [`proofFields(g: RollingGrant)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L369) → `(string | number | string[])[]`
- [`proposalRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L376) → `RollingProposal`
- [`protectGroupEntry(entry: GroupEntry, anchor: string, parent: string, hostSeat?: string | undefined, reusable?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L327)
- [`proveRollingJoin(view, value: RollingGrant, candidateSigner: RollingSigner, holdDoor?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L357)
  The candidate's proof for its grant. A door entrant that agreed to hold the door when no other holder is online (the app shows the one-line disclosure first) passes `holdDoor`; only then is it an eligible holder.
- [`proveRollingSeat(view, memberSigner: RollingSigner)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L395) → `Promise<Position & { type: "seat"; member: string; proof: string; } & { state: string; }>`
  An added member proves it learned of its admission: it signs the room's head, which names it. The room certifies that proof as the member's seat. Until then the member is only arriving: it votes on nothing and counts toward no quorum, so a member that never learns it was added blocks nothing, however small the room.
- [`purge()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/purge.ts#L13) → `Promise<void>`
  Delete everything p2party stores on this origin: the identity and its database, the rooms kept for a reload, the received files in the origin's private file system, the room preferences in localStorage, and this tab's reload handoffs in sessionStorage. Close the page's rooms first: a room still open keeps writing. A file the browser refuses to remove makes this reject with one StorageFailedError (`failures`: each file and the browser's error for it) after everything else was done.
- [`ranges(bits: Uint8Array<ArrayBufferLike>, count: number, set: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L71) → `[number, number][]`
  Ranges [start, end) of the indices set in `bits` below `count`, or not.
- [`readBlindInvite(hash: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L103) → `BlindChatInvite`
- [`readChunk(plain: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L122) → `{ proof: Uint8Array<ArrayBufferLike>[]; chunk: Uint8Array<ArrayBufferLike>; }`
- [`readControl(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L221)
- [`readDoorHeld(view, f: DynamicFrame, origins: ReadonlySet<string>, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L70) → `Promise<DoorHeld | undefined>`
  A member's check of a `door-held`: an eligible holder of this epoch, signed, not from the future, at an origin of the signed directory (or empty: the holder stopped). An origin the directory does not list is ignored: no announcement can name a host to keep out of ICE, or turn lookups off for the room.
- [`readDoorPass(view, f: DynamicFrame, seen: Set<string>, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L131) → `Promise<{ holder: string; to: string; epoch: number; } | undefined>`
  A check of a `door-pass`, by its recipient or by the coordinator that relays it. `seen` keeps the signatures already used, so a replay does nothing.
- [`readExchangeMessage(bytes: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L67) → `Record<string, unknown>`
  Read one: a JSON object, or nothing for a binary message.
- [`readGroupEntry(hash: string, hostCopy?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L196) → `GroupEntry`
- [`readHello(channel: DoorChannel, record: Record<string, unknown>, locatorCommitment: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L244) → `Promise<{ door: DoorRecord; invite: DynamicGroupInvite; offer: Uint8Array; }>`
  Check a holder's hello and the offer it came with against the locator this arrival knocked at: signed with the door key of a door record that commits to it, inside this completed session, over exactly the anchor, head and coordinator of the invitation in the same record. Anything else is a squat, before any description is made.
- [`readIntroductionContact(raw: unknown, roomId: string, anchor: string, ticket: string, parent: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L390) → `Promise<{ contact: GroupIntroductionContact; entry: GroupEntry; }>`
- [`readLookupHint(fields: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L154) → `LookupHint`
- [`readLookupPolicy(fields: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L108) → `RoomLookupPolicy`
- [`readOperators(fields: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L24) → `OperatorPair`
- [`readParts(f: DynamicFrame, limit: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L351) → `SealedPart[]`
- [`readRollingInvite(input: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L120) → `DynamicGroupInvite`
- [`readRollingReply(input: string, invite: DynamicGroupInvite, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L186) → `DynamicGroupAnswer`
- [`readSdkMessage(session: P2PartySession, inbox: Inbox, signal: AbortSignal, frameLength: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L546) → `Promise<Uint8Array<ArrayBufferLike>>`
- [`readSignedLookup(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookupAuthority.ts#L22) → `SignedRoomLookup`
- [`readSignedText(plain: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L1043) → `unknown`
- [`readVaultClaim(value: unknown, lifetime: VaultLifetime)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupReload.ts#L86) → `VaultClaim | undefined`
  The vault claim in a value a page kept, when it is one and still fresh; otherwise undefined. Read it before {@link GroupReload.restore}: a value from storage may be anything.
- [`recordNamedEvent(report, { stage, detail }: { stage: Stage; detail?: Details; })`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L142) → `void`
  Match terminal path outcomes to this local peer. Its ID and the issuer's response stay out of the copyable connection report.
- [`recordStage(stage, detail?: Record<string, string | number | boolean>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L97) → `void`
- [`recoveryOpeningAllowed(entry: GroupEntry, approved?: OperatorPair | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L131) → `boolean`
  A certified room can rotate its public invite. Local recovery consent still names the original introduction operators.
- [`requireRollingMember(view, id: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L123) → `string`
- [`requireSigningAlgorithm(suite: IdentitySigningSuite)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/signing.ts#L20) → `void`
- [`reserveHosted(key: string, price: number, maxCharge: number, signal: AbortSignal, claim?: string | undefined, onWaiting?: (() => void) | undefined, split?: { origin: string; role: "primary" | "secondary"; } | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L224)
- [`reserveSponsored(key: string, signal: AbortSignal, onWaiting?: (() => void) | undefined, claim?: string | undefined, split?: { origin: string; role: "primary" | "secondary"; } | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L215)
  Queue only sponsored joins that are waiting for an active seat to expire.
- [`resignRollingText(view, signer: RollingSigner, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L174) → `Promise<RollingText>`
  Bring this browser's own unsent text, saved by a release before `after`, into the current format: it follows nothing and keeps its id, signed again with the member's identity. Anything else is refused.
- [`restoreVoteCheckpoint(signer: RollingSigner, view, lock?: VoteCheckpoint | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L49) → `void`
- [`retryHelps(problem)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L173) → `boolean`
  Whether another attempt can help with a problem.
- [`reusableGroupEntry(entry: GroupEntry)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L127) → `boolean`
- [`rollingAncestor(current, epoch: number, head: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L77) → `Head | undefined`
  Only a locally verified chain can supply this position. The weak reference avoids keeping a complete copy of every historical roster in memory.
- [`rollingBytes(purpose: string, fields: unknown[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L28) → `Uint8Array<ArrayBuffer>`
- [`rollingChangeId(value: RollingProposal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L496) → `Promise<string>`
  The digest of a proposed change alone, without the state it makes.
- [`rollingContext(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L97) → `Readonly<{ roomId: string; anchor: string; epoch: number; head: string; }>`
- [`rollingContextFields(c: Readonly<{ roomId: string; anchor: string; epoch: number; head: string; }>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L120) → `(string | number)[]`
- [`rollingDeparture(view, departed: string, retain?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L462) → `Promise<Position & { type: "remove"; departed: string; retain?: true; } & { state: string; }>`
- [`rollingDisplayName(name: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L229) → `string | undefined`
- [`rollingDoor(view, door, consent?: string | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L533) → `Promise<Position & { type: "door"; door: DoorRecord; consent?: string; } & { state: string; }>`
- [`rollingHandoff(view, successor?: string | undefined, retain?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L440) → `Promise<Position & { type: "handoff"; successor: string; retain?: true; } & { state: string; }>`
- [`rollingHash(purpose: string, fields: unknown[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L31) → `Promise<string>`
- [`rollingHead(change: string, state: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L529) → `Promise<string>`
  A head: the digest of a change and of the room state it makes. Votes sign it and the next change names it as its parent, so whoever holds a head holds a commitment to the whole room at that head.
- [`rollingInvitation(view, ticket: string | null, reusable?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L487)
- [`rollingInviteExpired(invite: DynamicGroupInvite, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L24) → `boolean`
- [`rollingInviteLink(value: DynamicGroupInvite)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L84) → `string`
- [`rollingLookupBinding(invite: DynamicGroupInvite)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L150) → `string[]`
- [`rollingMajority(size: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L551) → `number`
- [`rollingMember(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L241) → `Readonly<{ identity: string; fingerprint: string; name?: string; }>`
- [`rollingProposalId(value: RollingProposal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L532) → `Promise<string>`
  The head a proposed change makes once it is certified.
- [`rollingReplyText(answer: DynamicGroupAnswer, invite: DynamicGroupInvite, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupInvite.ts#L170) → `string`
- [`rollingStartAt(chain: RollingChain, head: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1260)
  Where a proof that starts at `head` begins in `chain`, and what it carries of that head: the founding record when the head is the anchor, else the head's change digest and state. `chain` is this member's own, which it verified when it received it: its changes are replayed here, not verified again. Undefined when the chain never passed through `head`.
- [`rollingStateDigest(view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1142) → `Promise<string>`
  The SHA-512 digest of a verified view's state: what the change that made its head recorded.
- [`roomBlindRendezvous()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/services.ts#L32) → `BlindRendezvous`
- [`roomContactProvider()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/services.ts#L22) → `Promise<ContactSignatureProvider>`
- [`roomCryptoEnabled(room: Readonly<{ wireVersion: number; authMode: string; pqMode: string; }>, allowed?: RoomCryptoPolicy, requiredSigningSuite?: string | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/cryptoPolicy.ts#L13) → `boolean`
  The reviewed release can retire a parameter set or a shared dependency. A room's authenticated policy is immutable, including when a tab rejoins.
- [`roomCryptoPolicy()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/services.ts#L25) → `RoomCryptoPolicy`
- [`roomEnvironment()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L137) → `RoomEnvironment`
  The configured environment. The accessors live in services.ts, apart from what invitation links need, so a page that only reads a link stays small.
- [`roomIntroducers(config: PrivateOptions, entries: readonly ServerDescriptor[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L52) → `LookupIntroducer[] | undefined`
- [`roomLookupHints(entries: readonly ServerDescriptor[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L383) → `LookupHint[]`
- [`roomPilot()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L150) → `RendezvousPilot`
- [`roomPublicOrigin()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L147) → `string`
- [`roomSetting(key: K)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L139) → `NonNullable<RoomEnvironment[K]>`
- [`roomSigningPreference()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/services.ts#L28) → `(() => Promise<IdentitySigningSuite>) | undefined`
- [`roomWasmBinary()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/services.ts#L19) → `Promise<ArrayBuffer>`
- [`sameDoorRecord(a, b)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L128) → `boolean`
  The same door record, field by field.
- [`sameMember(a: Readonly<{ identity: string; fingerprint: string; name?: string; }>, b: Readonly<{ identity: string; fingerprint: string; name?: string; }>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L263) → `boolean`
  The same seat: identity, connection certificate and name.
- [`saveOperators(service?: OperatorService | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L70) → `void`
- [`savedOperators()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L60) → `OperatorService | undefined`
- [`scoutCandidates(certificate: RTCCertificate, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupLink.ts#L68) → `Promise<boolean>`
  Look at this browser's own candidates on a connection made for that alone and closed after, to which no remote description is ever applied: whether a link needs an address lookup.
- [`sdkGroupEnvelopes()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L41) → `Promise<GroupEnvelopeModule>`
  Load the envelope implementation on first use.
- [`sealAdmission(module: GroupEnvelopeModule, options)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L337) → `Promise<AdmissionCapsule>`
- [`sealedAnswering(carrier: IntroductionCarrier, options: { module: GroupEnvelopeModule; knockId: string; wasmBinary?: ArrayBuffer | Uint8Array; })`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L583) → `IntroductionCarrier`
  The arrival's end. It takes the prekey from the offer, sends its capsule with its sealed digest of the offer, and hands the offer on only once the coordinator confirmed, under the coordinator's key, that it is the offer it sent. Everything after is sealed each way: a description, a candidate, the end of candidates or an outcome reaches the exchange only authenticated. A proof's pieces pass as they are: they verify themselves.
- [`sealedLane(secret: AdmissionSecret, bound: SealedBinding, arrival: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L419) → `Promise<ControlLane>`
  The sealed channel between an arrival and the coordinator: one lane each way (controlLane.ts), under AES-256-GCM keys that HKDF-SHA-512 derives from the admission capsule's secret, salted with the knock, the room's anchor and both ends' identities. Each lane counts its own records, and a receiver accepts only the next: a holder in between can drop a record, which ends the channel, but cannot read, alter, insert, reorder or replay one in either direction. Exported for the tests, which play a coordinator that confirms another offer than the arrival was shown.
- [`sealedOffering(carrier: IntroductionCarrier, prekey: AdmissionPrekey, bound: SealedBinding)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L493) → `IntroductionCarrier`
  The coordinator's end of a door. Its offer leaves in the clear with the prekey (a holder that forwards it signs the hello over it). The arrival's first message carries its capsule, exactly once; from then on every message is sealed, each way under its own key and counter. The first sealed records are each end's digest of the offer: the coordinator ends the exchange when the arrival saw another offer than it sent.
- [`seatFields(p: Position & { member: string; })`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L373) → `(string | number)[]`
  What an added member signs to take its seat: the head that names it.
- [`selectRoomLookup(policy: RoomLookupPolicy, cached: readonly LookupHint[], introductions: readonly LookupIntroducer[] | undefined, known?: readonly KnownOperator[], draw?: (length: number) => number, approved?: (hint: LookupHint) => boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L404) → `LookupHint | undefined`
  Unknown ownership of a historical custom introduction fails closed. The directory authenticates keys and roles, not administrative independence.
- [`sendSdkMessage(session: P2PartySession, link: Pick<VolunteerLink, "send">, bytes: Uint8Array<ArrayBufferLike>, check: () => void)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L532) → `Promise<void>`
- [`serveKnock(knock: DoorKnock, socket: DoorSignaling, holding: DoorHolding)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L1003) → `Promise<void>`
  Answer one knock as the door's holder. Never throws.
- [`shareableLookups(hints: readonly LookupHint[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L368) → `LookupHint[]`
  Leave space in an invitation for the room authority and contact keys.
- [`signDoor(key: DoorSigningKey, message: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L110) → `Promise<Uint8Array<ArrayBuffer>>`
- [`signDoorConsent(view, door, signer: RollingSigner)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L524) → `Promise<string>`
  The opener's consent to the door it turns on, signed with its certified group identity. Nobody can open a door in another member's name.
- [`signDoorFreshness(view, signer: RollingSigner, at?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L80) → `Promise<DoorFreshness>`
  This member's signature over its current head. Refused for a head with no door to attest for.
- [`signDoorHeld(view, signer: RollingSigner, origin: string, at?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L47) → `Promise<DynamicFrame>`
  This holder's signed announcement; an empty origin: it stopped.
- [`signDoorPass(view, signer: RollingSigner, to: string, at?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L108) → `Promise<DynamicFrame>`
  A holder's signed request that `to` takes the door over.
- [`signGuestReply(entry: GroupEntry, ticket: string, reply: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L438) → `Promise<string>`
- [`signHello(channel: DoorChannel, door, doorKey: DoorSigningKey, invite: Pick<DynamicGroupInvite, "anchor" | "head" | "coordinator">)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L219)
- [`signRollingAlive(view, signer: RollingSigner, challenge: RollingProbe)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L220) → `Promise<RollingAlive>`
- [`signRollingDisconnect(view, signer: RollingSigner, departed: string, lostAt: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L352) → `Promise<RollingDisconnect>`
  The transport supplies the time its own direct edge to the member dropped, after the grace period has passed without a replacement link.
- [`signRollingLeave(view, signer: RollingSigner, successor?: string | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L708) → `Promise<RollingLeave>`
- [`signRollingLoss(view, signer: RollingSigner, challenge: RollingProbe, lostDirectAt: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L205) → `Promise<RollingLoss>`
  The transport supplies the time of this witness's authenticated direct edge loss and checks for a live replacement before signing. It keeps addresses local.
- [`signRollingProbe(view, signer: RollingSigner, target: string, nonce?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L87) → `Promise<RollingProbe>`
- [`signRollingReceipt(view, signer: RollingSigner, text: RollingText, current?)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L257) → `Promise<RollingReceipt>`
- [`signRollingStandby(view, signer: RollingSigner, retain?: boolean)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L773)
- [`signRollingText(view, signer: RollingSigner, n: string, body: string, bytes?: Uint8Array<ArrayBuffer> | undefined, afterText?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L146) → `Promise<RollingText>`
  Sign one immutable message for the complete certified room. The transport seals the signed record in a per-recipient envelope; a forwarding coordinator that is not a recipient carries it without reading it.
- [`signRoomLookup(signer: RollingSigner, binding: unknown[], proposed: RoomLookupPolicy, measure: (value?: SignedRoomLookup) => number, maxLength: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookupAuthority.ts#L45) → `Promise<{ policy: RoomLookupPolicy; signature: string; } | undefined>`
- [`signedLookupFields(value: SignedRoomLookup)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookupAuthority.ts#L16) → `(string | (string | (string | string[])[] | (string | null)[][])[])[]`
- [`signingAlgorithmEnabled(suite: string, allowed?: RoomCryptoPolicy)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/cryptoPolicy.ts#L4) → `boolean`
- [`stunHost(value: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionLookup.ts#L14) → `string | undefined`
- [`subscribeTimeline(listener: () => void)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L163) → `() => void`
- [`timelineReport()`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L169) → `string`
- [`until(promise: Promise<T>, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L147) → `Promise<T>`
- [`validGroupId(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L16) → `boolean`
- [`validRollingRoomId(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L16) → `boolean`
- [`validRollingTime(v: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L301) → `boolean`
- [`validSecretEncoding(value: unknown, byteLength: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L18) → `boolean`
- [`validateContact(value: VolunteerContact, role: VolunteerRole)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L96) → `void`
- [`validatePrivateGroupContact(value: unknown, groupId: string, seat: "host" | "guest1" | "guest2")`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L19) → `PrivateGroupContact`
- [`verified(view, h: Pick<History, "retired" | "retiredPins">, previous?: Head | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L128)
- [`verifiedFileDigest(text: RollingText)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L56) → `string | undefined`
- [`verifyAdmissionHead(a: AdmissionHead)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L102) → `Promise<void>`
  Check the head a newcomer's chain reached before it signs its admission. Throws `DoorCoordinatorUnproven` when the head is not the invitation's or its coordinator is not the link's other end; for an arrival through a door that is `DoorSquatted`, since the door's holder vouched for that coordinator and head, as it is when the door the arrival knocked at is not the head's. Throws `DoorNotCurrent` when that door is stale or too few members signed that the head is current, and `LinkTooOld` when the head no longer certifies the link whose door the arrival came through.
- [`verifyChunk(manifest: FileManifest, index: number, plain: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L271) → `Promise<Uint8Array<ArrayBufferLike>>`
  Check one decrypted chunk against the author's signed root.
- [`verifyDoor(publicKey: string, message: Uint8Array<ArrayBufferLike>, signature: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L116) → `Promise<boolean>`
- [`verifyDoorFreshness(view, signatures: unknown, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L149) → `Promise<void>`
  The check of an arrival through the typed door, over its first link: the head's door must be current, and the head the room's current one.
- [`verifyFileManifest(value: unknown, anchor: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L234) → `Promise<FileManifest>`
  Check a manifest's shape and its author's signature.
- [`verifyGuestReply(entry: GroupEntry, ticket: string, message: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L476) → `Promise<string>`
- [`verifyHeadFreshness(view, signatures: unknown, now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L131) → `Promise<void>`
  A newcomer's check that `view`, a head it verified itself, is the room's current one: at least `doorQuorum` distinct members of `view` signed it recently.
- [`verifyLookupDirectory(documents: readonly DirectoryDocument[], now?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L177) → `Promise<ServerDescriptor[]>`
- [`verifyMerkle(root: Uint8Array<ArrayBufferLike>, count: number, index: number, leaf: Uint8Array<ArrayBufferLike>, proof: readonly Uint8Array<ArrayBufferLike>[])`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L89) → `Promise<boolean>`
  Check a leaf against a root for a tree of `count` leaves.
- [`verifyRollingAlive(view, challenge: RollingProbe, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L282) → `Promise<RollingAlive>`
- [`verifyRollingChain(value: unknown, anchor?: string | undefined, expectedHead?: string | undefined, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1438)
  For a newcomer, pin both the founding digest and the private invitation head. A member can resume a stream from its own already-verified view.
- [`verifyRollingDisconnect(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L377) → `Promise<RollingDisconnect>`
  Verify an observation for this exact head. A record from another room, epoch or head, about another member, by a non-member or by the departed member itself, dated in the future, or with a bad signature is refused.
- [`verifyRollingGenesis(value: unknown, expectedAnchor?: string | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L213)
- [`verifyRollingLeave(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L732) → `Promise<RollingLeave>`
- [`verifyRollingLoss(view, challenge: RollingProbe, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L275) → `Promise<RollingLoss>`
- [`verifyRollingProbe(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L116) → `Promise<RollingProbe>`
- [`verifyRollingProposal(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L628) → `Promise<RollingProposal>`
- [`verifyRollingReceipt(view, value: unknown, original: RollingText, expectedRecipient: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L312) → `Promise<RollingReceipt>`
- [`verifyRollingSignature(identity: string, bytes: Uint8Array<ArrayBuffer>, signature: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L35) → `Promise<void>`
- [`verifyRollingStandby(view, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L803)
- [`verifyRollingStart(value: unknown, anchor: string, head: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1237)
  The verified view at `head`, from the state a proof carries: the state must be the one the head commits to, in the room `anchor` names. The caller trusts `head` (an invitation named it); nothing else is taken on trust.
- [`verifyRollingText(view, value: unknown, recipientIdentity?: string | undefined, bytes?: Uint8Array<ArrayBuffer> | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L204) → `Promise<RollingText>`
- [`verifyRollingVote(view, proposal: RollingProposal, value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L662) → `Promise<RollingVote>`
- [`verifyRoomLookup(signer: string, binding: unknown[], value: SignedRoomLookup)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookupAuthority.ts#L72) → `Promise<void>`
- [`verifySuccessorProof(proof: Uint8Array<ArrayBufferLike>, known: KnownPosition, offered: { head: string; coordinator: RollingMember; }, now?: number | undefined)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L253) → `Promise<{ view: RollingView; certificates: RollingCertificate[]; }>`
  An arrival's check, inside the door session and before it makes a description. The proof starts at the head the arrival holds: its stored view, or the state that head commits to (the founding record, for a head that is the anchor), with the coordinator it names. The changes verify from there to the head it is offered, none skipped; the coordinator certified at the offered head is the one that offers; and a recent quorum of that head's members signed that it is the room's current head, so a removed coordinator cannot show the changes that once elected it.
- [`voteCheckpoint(signer: RollingSigner, view)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L36) → `VoteCheckpoint | undefined`
- [`voteRecord(value: unknown)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L535) → `RollingVote`
- [`waitForService(delay: number, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L29) → `Promise<void>`
- [`waitingSeats(key: string, signal: AbortSignal, origin?: string)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L170) → `Promise<{ host: string; guest: string; }>`
- [`wipeGroupIdentity(identity: GroupIdentity)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupSigningIdentity.ts#L64) → `void`

### Classes

- [`AdmissionEnded`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L150)
  The room did not seat this browser: its link to the coordinator ended first (`link`; the cause is why the link closed), the room removed it (`retired`), or the coordinator said it did not admit it, or the wait was for an invitation this room no longer holds (`introduction-ended`).
- [`AdmissionLanes`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/admissionLanes.ts#L34)
  - `penalized(name: string)` → `boolean`
  - `run(name: string, task: () => Promise<T>, penalty?: boolean)` → `Promise<T>`
- [`ControlLane`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/controlLane.ts#L32)
  An unpadded lane beside a session's uniform cells: short records under AES-256-GCM keys the session exports, one per direction, with the record's sequence number as its nonce. The receiver accepts only the next number, so a record is never replayed, dropped unnoticed or reordered.
  - `seal(piece: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBuffer>>`
  - `open(record: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBuffer>>`
- [`ControlQueue`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupControlQueue.ts#L22)
  - `push(key: K, task: () => Promise<void>)` → `Promise<boolean>`
  - `pending(key: K)` → `number`
- [`ControlRecordOutOfOrder`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/controlLane.ts#L10)
  A control record carried another number than the next one. `got` above `expected`: records the sender numbered did not arrive before it (skipped, or reordered); below: a record arrived twice. `lastSent` is the number of the last record this end sealed on the lane, -1 before its first: what it had sent the other way when the order broke.
- [`DoorAbsent`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L99)
  Nobody holds the door at any instance that ranks for it.
- [`DoorBudgetExceeded`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L39)
  A door record would not fit in what is left of the knock's budget. It is refused before any of its frames leaves.
- [`DoorClosedError`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L159)
- [`DoorCoordinatorUnproven`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L122)
  The certified chain did not show the coordinator this browser was sent to as the room's: someone substituted it.
- [`DoorDirectory`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L392)
  The door's directory, loaded as soon as the door is on and retried with backoff: an empty or failed load is never kept as a result.
  - `ensure()` → `Promise<void> | undefined`
  - `close()` → `void`
- [`DoorFreshnessBook`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L162)
  The coordinator's book of members' signatures for its current head: the newest of each member, dropped when the head changes.
  - `add(view, value: unknown, now?: number)` → `Promise<boolean>`
  - `attestation(view, now?: number)` → `DoorFreshness[] | undefined`
  - `ready(view, signal: AbortSignal)` → `Promise<DoorFreshness[]>`
- [`DoorHandshakeFailed`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L47)
  The PIN handshake failed on this end: a wrong PIN, or a tampered frame.
- [`DoorKeeper`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L205)
  - `holder()` → `DoorHeld | undefined`
  - `holderOrigins()` → `Set<string>`
  - `prune()` → `void`
  - `heardHolder(held: DoorHeld)` → `void`
  - `takeOver(epoch: number)` → `void`
  - `schedule(delay?: number)` → `void`
  - `evaluate()` → `Promise<void>`
  - `probe(holding: Holding, door, secrets: HeldSecrets)` → `Promise<void>`
  - `release(forget?: boolean)` → `Promise<void>`
  - `leave()` → `Promise<void>`
  - `close()` → `void`
- [`DoorKnock`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L202)
  One end of a knock: the arrival's or the holder's. Frames are numbered from 0 in each direction; the server ends a knock that breaks the order or its limits.
  - `send(data: Uint8Array<ArrayBufferLike>)` → `void`
  - `recv(signal?: AbortSignal | undefined)` → `Promise<Uint8Array<ArrayBuffer>>`
  - `accept()` → `void`
  - `end(reason: DoorEndReason)` → `void`
  - `deliver(seq: unknown, data: unknown)` → `void`
  - `finish(end: DoorKnockEnded)` → `void`
- [`DoorKnockEnded`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L169)
  The knock ended before its session did.
- [`DoorNotCurrent`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L139)
  The head a newcomer was shown has a stale door, or too few of its members signed recently that it is the room's current head.
- [`DoorOperators`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L256)
  - `servedAt(origin: string, directory?: readonly DoorInstance[] | undefined)` → `boolean`
  - `verify(directory: readonly DoorInstance[])` → `void`
  - `contactedAt(origin: string, directory?: readonly DoorInstance[] | undefined)` → `boolean`
  - `contactedEntries(directory?: readonly DoorInstance[] | undefined)` → `DoorInstance[] | undefined`
  - `excluded()` → `Set<string>`
  - `origins()` → `string[]`
  - `checkpoint()` → `DoorOperatorsCheckpoint`
  - `lookup(lookupUrls: readonly string[])` → `string[]`
- [`DoorPinRefused`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L106)
  The door's holder did not confirm the PIN.
- [`DoorRefusals`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L350)
  The holder's online-guess limit (spec section 3.3): at most 30 attempts per five minutes for one door, then `busy` until the window ends, and at most two knocks in flight at once. Arrival keys are fresh at every knock, so a per-identity backoff would not apply.
  - `reserve()` → `number | false`
  - `charge()` → `void`
  - `settle(at: number, confirmed: boolean)` → `void`
- [`DoorSignaling`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L343)
  One protocol-8 socket. A holder opens doors and answers knocks with {@link onKnock}; an arrival knocks with {@link knock}. Every socket logs in with its own fresh Ed25519 key, so two sockets of one browser are unlinkable to the server.
  - `send(frame: object)` → `void`
  - `forget(knockId: string)` → `void`
  - `open(locator: string, doorKey: DoorSigningKey, replace?: boolean)` → `Promise<DoorOpenOutcome>`
  - `close(locator: string)` → `Promise<void>`
  - `knock(locator: string)` → `DoorKnock`
  - `relay()` → `RelayIssuer`
  - `onKnock(handler: (knock: DoorKnock) => void)` → `void`
  - `onReplaced(handler: (locator: string, doorKey?: string) => void)` → `void`
  - `disconnect()` → `void`
- [`DoorSquatted`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L114)
  Two browsers answer at the door, or the one that answers does not hold the room's certified door key.
- [`DoorSuiteUnknown`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L41)
- [`DoorUnanswered`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/admissionLanes.ts#L14)
  The arrival was offered a link and gave no valid answer.
- [`DynamicGroupLink`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupLink.ts#L119)
  - `description(type: "answer" | "offer", gatherMs?: number | undefined)` → `Promise<VolunteerDescription>`
  - `onCandidate(listener: (candidate: string | null) => void)` → `void`
  - `addCandidate(candidate: string | null)` → `Promise<void>`
  - `accept(contact: Readonly<{ identity: string; fingerprint: string; name?: string; }>, description: VolunteerDescription, type: "answer" | "offer")` → `Promise<void>`
  - `start()` → `void`
  - `send(frame: DynamicFrame)` → `Promise<void>`
  - `retryDirect()` → `void`
  - `relayed(relayAddresses?: ReadonlySet<string> | undefined)` → `Promise<boolean | undefined>`
  - `retirePeerRoutes()` → `void`
  - `close(why?: string, cause?: unknown, keepSignal?: boolean)` → `void`
- [`EarlyRecords`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupControlQueue.ts#L69)
  - `hold(peer: K, value: V, pending: boolean)` → `boolean`
  - `take(isMember: (peer: K) => boolean, isPending: (peer: K) => boolean)` → `[K, V][]`
  - `drop(peer: K)` → `void`
  - `count(peer: K)` → `number`
- [`FileReceiver`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L826)
  Receives files, from their author or from any member that re-seals.
  - `manifest(sealer: string, envelope: string, key: GroupContentKey, plain: Uint8Array<ArrayBufferLike>)` → `Promise<void>`
  - `knows(sealer: string, envelope: string)` → `boolean`
  - `chunk(sealer: string, envelope: string, index: number, body: Uint8Array<ArrayBufferLike>)` → `Promise<void>`
  - `forget(sealer: string)` → `void`
  - `flush()` → `Promise<void>`
- [`FileSender`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L175)
  Sends one file to each recipient, under a key only it can open.
  - `run(signal: AbortSignal, confirmed: (bytes: number) => void)` → `Promise<void>`
  - `have(from: string, envelope: unknown, missing: unknown, token: unknown)` → `Promise<void>`
  - `ack(from: string, envelope: unknown, got: unknown, token: unknown)` → `Promise<void>`
  - `receipt(from: string, signature: unknown)` → `Promise<void>`
  - `forget(id: string, envelope?: string | undefined)` → `void`
  - `close()` → `void`
- [`GroupAssembler`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L125)
  - `push(piece: Uint8Array<ArrayBufferLike>, budget: number)` → `Uint8Array<ArrayBuffer> | undefined`
- [`GroupElection`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupElection.ts#L39)
  Before reserving any membership vote, agree which survivor can actually collect the quorum. Reports contain certified room keys, never addresses. The room certificate still needs each voter's own ordinary signed ballot.
  - `reset()` → `void`
  - `selected(v)` → `string | undefined`
  - `prepared(v)` → `boolean`
  - `refresh()` → `Promise<void>`
  - `receive(source: string, f: DynamicFrame)` → `Promise<void>`
- [`GroupEnvelopeSession`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L339)
  - `digest(identity: string)` → `Promise<MemberDigest>`
  - `available(peer: string)` → `Promise<number>`
  - `refresh(peer: string)` → `Promise<void>`
  - `receive(f: DynamicFrame)` → `Promise<boolean>`
  - `open(author: string, envelope: string, capsule: Uint8Array<ArrayBufferLike>, index: number, body: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike> | "unknown">`
  - `openKey(author: string, envelope: string, capsule: Uint8Array<ArrayBufferLike>)` → `Promise<"unknown" | GroupContentKey>`
  - `sealFor(to: string, signal?: AbortSignal | undefined)`
  - `askReseal(author: string, envelope: string)` → `Promise<void>`
  - `dropPeer(peer: string)` → `Promise<void>`
  - `destroy()` → `void`
- [`GroupEnvelopeUnknownKey`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopes.ts#L100)
  The capsule names a prekey this browser no longer holds.
- [`GroupLossChecks`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupFailure.ts#L55)
  A suspect is not a departure certificate. Each voter originates its own fresh, room-bound probe. Only witnesses that previously authenticated the target and personally lost that edge can corroborate an absence.
  - `reset()` → `void`
  - `probe(view, target: string)` → `Promise<ProbeOutcome>`
  - `receive(source: string, f: DynamicFrame)` → `Promise<void>`
- [`GroupReload`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupReload.ts#L153)
  - `own()` → `Promise<{ identity: GroupIdentity; certificate: RTCCertificate; }>`
  - `renew()` → `void`
  - `snapshot(state: T)` → `(Omit<T, keyof VaultClaim> & VaultClaim) | undefined`
  - `put(path: (string | number)[], value: unknown)` → `Promise<void>`
  - `saveTextKey(path: string[], bytes: Uint8Array<ArrayBuffer>)` → `Promise<void>`
  - `loadTextKey(path: string[])` → `Promise<Uint8Array<ArrayBuffer> | undefined>`
  - `putAll(entries: DataEntry[])` → `Promise<void>`
  - `get(path: (string | number)[])` → `Promise<T | undefined>`
  - `list(...path: string[])` → `Promise<T[]>`
  - `fileChunkIds()` → `Promise<string[]>`
  - `drop(...path: DataPath)` → `Promise<void>`
  - `saveFile(path: DataPath, file: File, entry: DataEntry, signal?: AbortSignal | undefined)` → `Promise<void>`
  - `readFile(path: DataPath, signal?: AbortSignal | undefined)` → `Promise<File>`
  - `append(message: GroupChatMessage)` → `Promise<void>`
  - `messageIndex()` → `Promise<SavedChatMessage[]>`
  - `readMessage(row: SavedChatMessage, signal?: AbortSignal | undefined)` → `Promise<GroupChatMessage>`
  - `messages()` → `Promise<GroupChatMessage[]>`
  - `close(keep?: boolean)` → `void`
- [`GroupTextQueue`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupTextQueue.ts#L2)
  Serialize text deliveries until every requested recipient has settled.
  - `send(deliver: () => Promise<void>)` → `Promise<void>`
- [`HistorySuffix`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupHistory.ts#L57)
  The certified changes from a view this browser already verified (the founding record for a newcomer, its stored head for a returning member) to a head a peer named. Each page must extend the head reached so far, so a history that forks from the base is never read; a head that precedes the base, or differs from it at the same height, is refused at once.
  - `request()` → `DynamicFrame`
  - `accept(frame: DynamicFrame)` → `Promise<void>`
- [`Inbox`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L163)
  - `push(record: Uint8Array<ArrayBuffer>)` → `void`
  - `next(signal: AbortSignal)` → `Promise<Uint8Array<ArrayBuffer>>`
  - `read(tag: number, signal: AbortSignal)` → `Promise<Uint8Array<ArrayBuffer>>`
  - `clear()` → `void`
- [`IntroductionError`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L89)
- [`LinkCarrier`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L830)
  A carrier over the holder's link to the coordinator: `door-admit` records one way and `door-reply` records the other, numbered per knock. Its inbox is bounded: a peer that sends more records or bytes than a door session can carry, or more than this end reads, ends the session.
  - `send(message: Uint8Array<ArrayBufferLike>)` → `Promise<void>`
  - `push(seq: number, bytes: Uint8Array<ArrayBufferLike>)` → `void`
  - `cancel(reason?: Error | undefined)` → `void`
  - `receive(signal: AbortSignal)` → `AsyncGenerator<Uint8Array<ArrayBufferLike>, void, unknown>`
  - `close()` → `void`
- [`LinkTooOld`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L131)
  The room's coordinator is no longer the one this link or this member's stored seat names, and the room could not show, inside the door session, the changes that prove its successor. Nothing was sent to it.
- [`PauseLimiter`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupFailure.ts#L287)
  Pause rounds per seat: one per certified head, and none within 30 s of the seat's restore.
  - `restored(id: string, now?: number)` → `void`
  - `quiet(id: string, now?: number)` → `number`
  - `start(id: string, head: string, now?: number)` → `boolean`
- [`PendingHeld`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L220)
  `door-held` frames kept until they can be checked: before the signed directory is here, or while this browser's own seat is on its way. Only from the holder itself or the coordinator, only for a holder the certified view names, one per holder and a few in all (the oldest goes).
  - `keep(view, edge: Edge, from: string, f: DynamicFrame)` → `boolean`
  - `take()` → `{ edge: Edge; from: string; f: DynamicFrame; }[]`
  - `clear()` → `void`
- [`PrivateGroupChatHistory`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupChatHistory.ts#L13)
  Messages belong to this open conversation. Appending keeps earlier entries in place.
  - `restore(rows: readonly SavedChatMessage[])` → `number`
  - `loadWindow(vault: Pick<GroupReload, "readMessage">, start: number, end: number, signal: AbortSignal)` → `Promise<{ failed: boolean; }>`
  - `append(message: Omit<GroupChatMessage, "id">)` → `number`
  - `hasFile(id: string)` → `boolean`
  - `window(start: number, end: number)` → `readonly GroupChatMessage[]`
  - `clear()` → `void`
- [`PrivateGroupReceiveWindow`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupDelivery.ts#L6)
  - `accept(sequence: bigint)` → `"new" | "duplicate" | "stale"`
- [`RollingTextWindow`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L334)
  One instance per room sender. Retried text can change route and keep its id. A second, differently signed message using that sequence earns no receipt.
  - `checkpoint()` → `string`
  - `deliver(text: RollingText, apply: () => void | Promise<void>)` → `Promise<boolean>`
  - `accept(text: RollingText)` → `"new" | "duplicate" | "stale"`
- [`RoomCalls`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomCalls.ts#L138)
  - `bindPlayback(peer: string, kind: RoomCallKind, url: string, element: HTMLMediaElement)` → `(() => void) | undefined`
  - `voiceLevel(peer?: string | undefined, currentTime?: number | undefined)` → `number | undefined`
  - `snapshot()` → `RoomCallState`
  - `subscribe(cb: () => void)` → `() => void`
  - `receiving(kind: RoomCallKind, peer?: string | undefined)` → `boolean`
  - `listening(kind: RoomCallKind, peer: string)` → `boolean`
  - `decline(kind: RoomCallKind, peer: string)` → `void`
  - `declined(kind: RoomCallKind, peer: string)` → `boolean`
  - `setListening(kind: RoomCallKind, peer: string, on: boolean)` → `void`
  - `setReceiving(kind: RoomCallKind, on: boolean, peer?: string | undefined)` → `void`
  - `setPlaying(peer: string, kind: RoomCallKind, playing: boolean, url: string)` → `void`
  - `setEnabled(kind: RoomCallKind, on: boolean)` → `Promise<void>`
  - `peers(identities: readonly string[], seated?: readonly string[])` → `void`
  - `receiveNative(edge: DynamicGroupLink, frame: DynamicFrame)` → `void`
  - `receive(author: string, index: number, part: SealedPart)` → `Promise<void>`
  - `close()` → `void`
- [`RoomFileSeeds`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L463)
  Verified room pieces are re-sealed under a dedicated key for each authorized reader.
  - `send(manifest: FileManifest, to: string, index: number, packed: Uint8Array<ArrayBufferLike>, signal: AbortSignal, host: Pick<FileSenderHost, "sealFor" | "sendSealed">, authorized: () => boolean)` → `Promise<void>`
  - `forget(to: string, envelope?: string | undefined)` → `void`
  - `close()` → `void`
- [`TextBoardError`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/textBoard.ts#L20)
- [`TextOrder`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupTextOrder.ts#L25)
  - `passed(from: string, after: string)` → `boolean`
  - `wait(from: string, after: string, signal?: AbortSignal | undefined)` → `Promise<void>`
  - `arrived(from: string, n: string)` → `void`
  - `abandoned(from: string, n: string)` → `void`
  - `shown(from: string, n: string)` → `void`
- [`VolunteerLink`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L287)
  - `companion()` → `RTCPeerConnection`
  - `send(bytes: Uint8Array<ArrayBuffer>)` → `void`
  - `writable(bytes: number, signal: AbortSignal)` → `Promise<void>`
  - `local(type: "answer" | "offer", signal: AbortSignal, gatherMs?: number | undefined, restart?: boolean)` → `Promise<VolunteerDescription>`
  - `onCandidate(listener: (candidate: string | null) => void)` → `void`
  - `addCandidate(candidate: string | null)` → `Promise<void>`
  - `remote(description: VolunteerDescription, type: "answer" | "offer", signal: AbortSignal, pinned?: string | undefined)` → `Promise<void>`
  - `close()` → `void`

### Values

- [`BINARY_GROUP_KINDS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L17)
  Sealed texts, sealed file writes and prekey advertisements carry binary bodies. Every other record is JSON.
- [`BLIND_CHAT_PATH`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatRoute.ts#L1)
- [`BLIND_GROUP_INVITE_PREFIX`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L13)
  How a room's link begins (groupEntryLink).
- [`CELL_GROUP_KINDS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L96)
  Sealed content: each record fills whole cells, so its size is hidden. Live audio and video (`group-call`) are sealed for their recipient like the rest and travel unpadded: a 65,490-byte cell for every 20 ms of voice costs megabits and the latency of sending them. A reader takes either form of any record, so an earlier release reads these as it read cells.
- [`CHUNK`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L65)
- [`COMPACT_INVITE_PREFIX`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatRoute.ts#L3)
- [`CONNECTION_PROBLEMS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L11)
  Every failure a room reports, by code.
- [`CONTROL_QUEUE_CAP`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupControlQueue.ts#L15)
  Bounded holding areas for envelope control records.
- [`CONTROL_QUEUE_WAIT_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupControlQueue.ts#L16)
- [`DEFAULT_SIGNALING_URL`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/defaults.ts#L9)
  The signaling server a browser uses until Settings names another.
- [`DEFAULT_STUN_URLS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/defaults.ts#L13)
  The address lookup (STUN) server a browser uses until told otherwise. One server: several slow ICE gathering down.
- [`DONE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L66)
- [`DOOR_BYTES_PER_DIRECTION`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L45)
- [`DOOR_FRAMES_PER_DIRECTION`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L44)
  Frames, and bytes, each end may send on one knock.
- [`DOOR_FRAME_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L42)
  Bytes one doorFrame may carry, decoded.
- [`DOOR_FRESH_EVERY_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L43)
  How often a member signs its head again while there is a door.
- [`DOOR_FRESH_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L39)
  How old a member's signature may be when a newcomer checks it.
- [`DOOR_KNOCK_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L47)
  A knock lasts at most this long on the server.
- [`DOOR_PROTOCOL_VERSION`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/protocol/src/wire.ts#L49)
  The one signaling protocol p2party-server speaks and its descriptor names: the door's (doorSignaling.ts of
- [`DOOR_RECORD_SUITE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L22)
  The words-and-PIN door's suite (spec section 4.1). A record naming any other suite is refused: the member leaves rather than falls back.
- [`DOOR_REQUEST_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L50)
  How long a request on a door socket waits for its answer. A socket the server is closing may never send one.
- [`DOOR_SHORT_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L61)
  The most a short record carries: one door frame, less the lane's tag, sequence number and authentication tag.
- [`DOOR_SKEW_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L41)
  The clock difference allowed between a member and a newcomer.
- [`DOOR_SUITE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L35)
- [`EARLY_RECORDS_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupControlQueue.ts#L18)
- [`EARLY_RECORDS_PER_PEER`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupControlQueue.ts#L17)
- [`ENVELOPE_CONTROL_KINDS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L41)
  Per-recipient envelopes for one peer-hosted group.
- [`ENVELOPE_KEY_DOMAIN`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L98)
- [`FILES_IN_FLIGHT`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L820)
  Files a recipient receives at once, in all and from one author.
- [`FILES_IN_FLIGHT_PER_AUTHOR`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L821)
- [`FILE_WINDOW`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L40)
  Chunks in flight to one recipient before it acknowledges them.
- [`GATHER_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L71)
  How long a description that is carried by hand waits for the browser to find its candidates: nothing can follow such a description.
- [`GROUP_ENVELOPE_ADVERT_ENTRY_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L37)
- [`GROUP_ENVELOPE_CAPSULE_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L36)
  Sizes fixed by the suite's wire format. They bound frame budgets.
- [`GROUP_ENVELOPE_MAX_STOCK`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L38)
- [`GROUP_ENVELOPE_SUITE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L16)
- [`GROUP_HANDOFF_KEY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/browserStorage.ts#L41)
  sessionStorage: where a page keeps its rooms' snapshots across a reload (GroupReload `snapshot`), so that `purge()` removes them. The room never reads or writes it; p2party.com keeps its snapshots here, as 0.24.1 did.
- [`GROUP_HISTORY_MAX`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupHistory.ts#L49)
  The most certificates one sync reads: a bound on the work a peer can ask of this browser, far above any room's history.
- [`GROUP_HOP_SUITE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L6)
  Every hop between two members uses this pair-session suite.
- [`GROUP_MESSAGE_POLICY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L14)
  The founder certifies this policy in the genesis record. A group can only change it through a certified switch to a second approved suite, and none exists yet.
- [`GROUP_PIECE_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L83)
- [`GROUP_SESSION_POLICY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L18)
- [`GROUP_SMALL_PIECE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L106)
  Records in flight before the writer waits for the reader's credit: this many cells, or this many small unpadded pieces (a live call sends fifty a second, and waits out a slow path's round trip).
- [`GROUP_SMALL_WINDOW`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L107)
- [`GROUP_VOTES_PER_PAGE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L89)
- [`GROUP_WINDOW`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L90)
- [`GROUP_WIRE_CONTROL`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L88)
  An unpadded control record: tag, u32 sequence, AES-256-GCM piece.
- [`GROUP_WIRE_CREDIT`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L86)
- [`HELLO`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L63)
- [`HOSTED_INVITE_PREFIX`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatRoute.ts#L2)
- [`INSTANCE_LIFETIME_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L97)
  An instance and its delegated key live at most this long; a page that stays open longer starts a new instance, as after a reload.
- [`LINK_CARRIER_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L822)
  Bytes one in-band door session may carry each way.
- [`LINK_CARRIER_RECORDS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L818)
  Records a door session may carry each way in-band: the offer, the pieces of a proof, the answer, the outcome and what trickles in.
- [`LINK_DOOR_DOMAIN`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L51)
  The salt of every value a link's door derives from the link's secret.
- [`LINK_PRIVATE_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomEntry.ts#L33)
  How long the private introduction runs alone before the link's door is tried as well.
- [`LOOKUP_DIRECTORY_KEY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/browserStorage.ts#L33)
  localStorage: the lookup servers a page was given (roomLookup).
- [`MAX_BLIND_GROUP_CODE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L56)
- [`MAX_CANDIDATE_CHARS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L74)
- [`MAX_EXTENDED_GROUP_CODE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L55)
- [`MAX_GROUP_CODE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L52)
- [`MAX_HANDSHAKE_RECORD`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L14)
- [`MAX_LINK_CANDIDATES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L73)
  Candidates one end of a link may trickle, and the length of one.
- [`MAX_RECORD`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L15)
- [`NO_ROOM_CALL`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomCalls.ts#L41)
- [`ONE_ROOM_KEY_DOMAIN`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/oneRoomKeys.ts#L20)
  Keys of the one room's words-and-PIN door.
- [`PAUSE_AFTER_RESTORE_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupFailure.ts#L284)
- [`PRIVATE_GROUP_RECEIVE_WIDTH`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupDelivery.ts#L3)
- [`PRIVATE_GROUP_SEATS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L2)
- [`PRIVATE_SESSION_POLICY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L54)
- [`PROOF_PIECE_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L143)
  Bytes of proof in one piece: it fits one short door record.
- [`READY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L62)
- [`RETIRED_HANDOFF_KEYS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/browserStorage.ts#L45)
  sessionStorage: where earlier releases kept a reload's handoff, which `purge()` removes too.
- [`ROLLING_GRANT_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L14)
- [`ROLLING_GROUP_INVITE_PREFIX`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupInviteRoute.ts#L15)
  How a room's invitation carried by hand begins (rollingInviteLink).
- [`ROLLING_PROBE_GRACE_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L25)
- [`ROLLING_PROBE_TTL_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L26)
- [`ROLLING_TEXT_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupProtocol.ts#L4)
- [`ROLLING_VERSION`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupProtocol.ts#L1)
- [`ROOM_CHUNK_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L39)
  Plaintext bytes per file chunk: one chunk, its proof and the record's header fill one 65,490-byte cell.
- [`ROOM_FILES_DIRECTORY`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/browserStorage.ts#L14)
  The origin-private directory where received files are written.
- [`ROOM_FILE_MAX_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L42)
  The largest file a room carries: 64 GiB. A manifest that names more is refused before anything is allocated for it.
- [`ROOM_FILE_MAX_CHUNKS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L43)
- [`ROOM_STEP_CODES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L50)
  What a room reports while it connects, by code: - an introduction's progress: `guest-opened`, `finding`, `free-introduction`, `free-introduction-retry`, `member-online`, `confirming`, and the stages of the private introduction itself (`discovery`, `identity`, `exchange`, `route`, `certificate`, `handshake`); - an attempt that runs without a relay: `no-relay-free` (the relay is busy), `no-relay` (none was offered); - why a knock at a door ended: `absent`, `refused`, `busy`, `done`, `interrupted`.
- [`ROOT`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L64)
- [`SCOUT_FRESH_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupLink.ts#L58)
  How long what a scout saw of this browser's candidates holds for a link made after it. An introduction starts one (DynamicGroup `scout`), so that the invitation link made once the two browsers have met need not wait for one of its own. 30 s covers a private introduction on a phone (11 to 14 s on the owner's iPhone on 5G, docs/one-room.md) with room to spare, and keeps short the time in which the browser may have changed networks since (a phone leaving Wi-Fi): a link made later looks again.
- [`START`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L61)
- [`SUCCESSOR_PROOF_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L161)
  The most a successor's proof may take, compressed: what one knock can carry to an arrival beside the offer, the candidates and the outcome.
- [`TEXT_BOARD_MAX_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/textBoard.ts#L3)
- [`TEXT_BOARD_PAGE`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/textBoard.ts#L4)
- [`TEXT_HOLD_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupTextOrder.ts#L15)
  Show each sender's group texts in the order it signed them.
- [`VERSION`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/version.ts#L4)
  This package's version, as its package.json gives it.
- [`VOLUNTEER_DEFAULT_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L2)
- [`VOLUNTEER_INTRO_MS`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L1)
- [`VOLUNTEER_MAX_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L3)
- [`VOLUNTEER_MAX_SDP`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L4)
- [`VOLUNTEER_MAX_TEXT_BYTES`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L5)
- [`VOLUNTEER_OFFER_PREFIX`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerLimits.ts#L6)
- [`automaticLookup`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L51)
- [`passPattern`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L13)
- [`rollingEpochKeys`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L96)
- [`signingAlgorithms`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/signing.ts#L10)

### Types

- [`AdmissionCapsule`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L333)
  The arrival's capsule for the coordinator's prekey, and their secret.
  - `receipt(label: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `wipe()` → `void`
- [`AdmissionDoor`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L63)
  What a completed door session established for an arrival: the commitment of the locator it knocked at and the door key that signed the hello.
- [`AdmissionHead`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L68)
- [`AdmissionPrekey`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L287)
  The coordinator's one-time admission prekey for one knock.
  - `open(envelope: string, capsule: Uint8Array<ArrayBufferLike>)` → `Promise<AdmissionSecret>`
  - `destroy()` → `void`
- [`AdmittingGroup`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L198)
  The part of a room the exchange uses.
- [`BlindChatInvite`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/blindChatInvite.ts#L12)
- [`BlindIntroductionStage`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L78)
- [`BlindRendezvous`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L56)
  A blind-discovery module and its delivery profiles.
  - `load()` → `Promise<{ module: BlindRendezvousModule; wasm: ArrayBuffer; }>`
- [`BlindRendezvousModule`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L87)
  - `connectBrowserPeer(options)` → `Promise<BrowserPeer>`
- [`BlindService`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomOptions.ts#L3)
- [`BrowserPeer`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L71)
  - `finishIntroduction()` → `void`
  - `send(bytes: Uint8Array<ArrayBufferLike>)` → `Promise<void>`
  - `receive(timeoutMs: number)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `stop()` → `Promise<unknown> | undefined`
- [`CarrierHint`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L55)
  Where a link sends its newcomer.
- [`ChunkStore`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L555)
  Where a recipient keeps a file's verified chunks, by index.
  - `put(index: number, chunk: Uint8Array<ArrayBufferLike>, inventory: () => SavedFile)` → `Promise<void>`
  - `commit()` → `Promise<void>`
  - `due()` → `boolean`
  - `file(manifest: FileManifest)` → `Promise<File>`
  - `drop()` → `Promise<void>`
- [`ConnectionProblem`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L36)
- [`DirectConsent`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupPaths.ts#L9)
- [`DoorAddress`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L1075)
  Which door an arrival knocks at.
- [`DoorArrival`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L1085)
  - `group(invite: DynamicGroupInvite, origin: string, keys: OneRoomDoorKeys | undefined, restored: { identity: GroupIdentity; certificate: RTCCertificate; })` → `Promise<JoiningGroup>`
- [`DoorChannel`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L160)
  An authenticated PIN session over one knock.
  - `send(message: unknown)` → `Promise<void>`
  - `short(bytes: Uint8Array<ArrayBufferLike>)` → `Promise<void>`
  - `receive()` → `Promise<Record<string, unknown>>`
  - `destroy()` → `Promise<void>`
- [`DoorEndReason`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L52)
- [`DoorEntry`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L1147)
- [`DoorFrames`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L73)
  Records over a knock: a kind byte, a continuation flag, then a piece.
- [`DoorFreshness`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorFreshness.ts#L46)
  One member's signature: its head is the room's at `at`.
- [`DoorHeld`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L75)
  A holder's signed announcement, as members keep it (doorAnnouncements.ts checks it). An empty origin: the holder stopped.
- [`DoorHolding`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L947)
  - `coordinator()` → `Readonly<{ identity: string; fingerprint: string; name?: string; }> | undefined`
  - `admit(request: DoorRequest, carrier: IntroductionCarrier, knockId: string, signal: AbortSignal)` → `Promise<void>`
- [`DoorInstance`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L100)
  A signal-role entry of the signed directory, as pickForRoom ranks it.
- [`DoorKeeperHost`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L109)
  - `view()`
  - `door()` → `KeptDoor | undefined`
  - `reachable(id: string)` → `boolean`
  - `secrets()` → `HeldSecrets | undefined`
  - `instances()` → `Promise<readonly DoorInstance[]>`
  - `admit(request: DoorRequest, carrier: IntroductionCarrier, knockId: string, signal: AbortSignal)` → `Promise<void>`
  - `announce(held: { epoch: number; origin: string; } | null)` → `void`
  - `pass(to: string, epoch: number)` → `void`
  - `contacted(origin: string, hosts: string[])` → `void`
  - `notice(notice: DoorNotice)` → `void`
  - `changed()` → `void`
- [`DoorKeys`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L37)
  What a door session needs of a door, wherever it comes from: typed words (Argon2id, then HKDF) or a link's secret (HKDF alone).
- [`DoorKnows`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L108)
  The coordinator and head an arrival already holds: a link's, or the ones a returning member stored.
- [`DoorNotice`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L92)
  - `squatted`: someone outside the room holds or took this door; - `rotated`: the room turned its door on again with new words and a new key, after a squat or after a member left for good; - `closed`: a member that knew the words left and no eligible holder remains, so the room closed its door; - `absent`: nobody holds the door; - `link-squatted`: someone else that has the room's invitation link holds that link's door. Guests still join by the link's introduction; make a new link to have the automatic fallback back.
- [`DoorOpenOutcome`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L53)
- [`DoorOperatorsCheckpoint`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAnnouncements.ts#L169)
  What a member keeps of R1 across reloads.
- [`DoorRecord`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L30)
  The certified state of a room's words-and-PIN door. `epoch` rises by one with every change. While the door is on, the record holds the commitment to the door's locator, the door key that proves a holder at the signaling server (fresh each time the door turns on) and the member who turned it on.
- [`DoorRequest`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L111)
  What an arrival asks of the room behind a door. A room whose coordinator is no longer the one in `knows` answers with the proof of its successor.
- [`DoorSecrets`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L63)
  What a member that may hold the door knows of it.
- [`DoorSessionOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSession.ts#L148)
- [`DoorSignalingOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L324)
- [`DoorSigningKey`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorSignaling.ts#L66)
  An Ed25519 key pair held as WebCrypto keys, with its raw public key.
- [`DynamicFrame`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupWire.ts#L8)
- [`DynamicGroup`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L498)
  - `lookupAfterIntroduction(stores: readonly string[], signal: AbortSignal)` → `Promise<string[]>`
  - `filterLookup(urls: readonly string[])` → `string[]`
  - `scout()` → `void`
  - `invitationOrigin()` → `{ anchor: string; head: string; } | undefined`
  - `signInvitationLookup(entry: GroupEntry)` → `Promise<void>`
  - `setIntroduction(contact: GroupIntroductionContact | null)` → `Promise<void>`
  - `activeIntroduction()` → `{ entry: GroupEntry; contact: GroupIntroductionContact; } | undefined`
  - `createInvite(returningMember?: string | undefined, ticket?: string | undefined, handCarried?: boolean | undefined, roomReturn?: "door" | "member-link" | "members-only" | undefined, via?: { door?: number; link?: true; relay?: true; } | undefined)` → `Promise<DynamicGroupInvite>`
  - `abandonInvite()` → `boolean`
  - `enteredThrough(origin: string)` → `void`
  - `waitForAdmission(invite: DynamicGroupInvite, signal: AbortSignal)` → `Promise<void>`
  - `prepareHandoff(signal: AbortSignal)` → `Promise<void>`
  - `checkpoint()` → `GroupCheckpoint | undefined`
  - `reconnect()` → `void`
  - `resumeFile(signal: AbortSignal, confirmed: (bytes: number) => void)` → `Promise<File | undefined>`
  - `answerInvite(invite: DynamicGroupInvite, trustedCoordinator: Readonly<{ identity: string; fingerprint: string; name?: string; }>, ticket?: { ticket: string; parent: string; } | undefined, returning?: boolean | undefined, via?: { door?: AdmissionDoor; handCarried?: boolean; relay?: OperatorRelay; } | undefined)` → `Promise<DynamicGroupAnswer>`
  - `trickle(id: string, found: (candidate: string | null) => void)` → `((candidate: string | null) => Promise<void>) | undefined`
  - `view()`
  - `advance(certificates: readonly RollingCertificate[])` → `Promise<void>`
  - `acceptAnswer(reply: DynamicGroupAnswer, trustedGuest: Readonly<{ identity: string; fingerprint: string; name?: string; }>, returning?: boolean | undefined)` → `Promise<void>`
  - `cancelInvite(id?: string | undefined)` → `void`
  - `retryLinks()` → `void`
  - `send(text: string, queued?: ((id: string) => void) | undefined)` → `Promise<void>`
  - `sendFile(file: File, signal: AbortSignal, confirmed: (bytes: number) => void)` → `Promise<void>`
  - `leave()` → `Promise<void>`
  - `close()` → `void`
  - `setDoor(on: boolean)` → `Promise<{ name: string; words: string; } | null>`
- [`DynamicGroupAnswer`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L247)
- [`DynamicGroupContact`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L232)
- [`DynamicGroupDoorOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L333)
  The words-and-PIN door of a room (spec sections 2 to 6).
  - `instances()` → `Promise<readonly DoorInstance[]>`
- [`DynamicGroupInvite`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L233)
- [`DynamicGroupOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L359)
- [`DynamicGroupState`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L254)
- [`EnvelopeControl`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L146)
  A control record as its author's delegated key signs it.
- [`EnvelopeHost`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L61)
  - `send(to: string, frame: DynamicFrame)` → `Promise<void>`
  - `target(peer: string)` → `EnvelopeTarget | undefined`
  - `member(id: string)` → `boolean`
  - `forget(peer: string)` → `void`
  - `stocked(peer: string)` → `void`
  - `reseal(from: string, envelope: string)` → `void`
- [`EnvelopeKey`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L52)
  A content key wrapped for a fixed set of recipients.
- [`EnvelopeKeyCertificate`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L144)
- [`EnvelopeTarget`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L49)
  A direct link keeps seven prekeys in stock, a coordinator path two.
- [`FileManifest`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L133)
  A file as its author signs it.
- [`FileReceiverHost`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L763)
  - `anchor()` → `string`
  - `send(to: string, frame: Record<string, unknown> & { kind: string; })` → `Promise<void>`
  - `authorOf(manifest: FileManifest)` → `Promise<boolean>`
  - `deliver(author: string, progress: FileProgress, transferId: string)` → `void | Promise<void>`
- [`FileSenderHost`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L121)
  - `sealFor(to: string, signal: AbortSignal)`
  - `sendSealed(to: string, header: { kind: "group-file" | "group-chunk"; index: number; }, part: SealedPart)` → `Promise<void>`
  - `reachable(to: string)` → `boolean`
  - `seated(id: string)` → `boolean`
  - `member(id: string)` → `boolean`
  - `verifyReceipt(from: string, manifest: FileManifest, signature: string)` → `Promise<boolean>`
  - `wake(signal: AbortSignal)` → `Promise<void>`
  - `waiting(ids: string[])` → `void`
- [`FileStorage`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomFiles.ts#L54)
  The part of the room's reload store files use.
  - `put(path: (string | number)[], value: unknown)` → `Promise<void>`
  - `putAll(entries: [(string | number)[], unknown][])` → `Promise<void>`
  - `fileChunkIds()` → `Promise<string[]>`
  - `get(path: (string | number)[])` → `Promise<T | undefined>`
  - `list(...path: string[])` → `Promise<T[]>`
  - `drop(...path: (string | number)[])` → `Promise<void>`
- [`GroupChatMessage`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupChatHistory.ts#L3)
- [`GroupCheckpoint`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupTransport.ts#L437)
- [`GroupContentKey`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopes.ts#L84)
  - `seal(index: number, plaintext: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `open(index: number, ciphertext: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `receipt(data: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `wipe()` → `void`
- [`GroupEntry`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L104)
- [`GroupEnvelopeModule`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L24)
  The part of the envelope module that the group transport uses.
  - `createGroupEnvelopes(scope: GroupEnvelopeScope, options?: { wasmBinary?: ArrayBuffer | Uint8Array; } | undefined)` → `Promise<GroupEnvelopes>`
- [`GroupEnvelopeScope`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopes.ts#L73)
  - `sign(message: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
- [`GroupEnvelopeUnknownKeyClass`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeApi.ts#L19)
  The capsule names a prekey this browser no longer holds.
- [`GroupEnvelopes`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopes.ts#L109)
  - `advertise(peer: Uint8Array<ArrayBufferLike>, target: 1 | 2 | 7)` → `Promise<Uint8Array<ArrayBufferLike> | null>`
  - `acceptAdvert(from: Uint8Array<ArrayBufferLike>, advert: Uint8Array<ArrayBufferLike>, verify: (message: Uint8Array, signature: Uint8Array) => Promise<boolean>)` → `Promise<void>`
  - `available(peer: Uint8Array<ArrayBufferLike>)` → `number`
  - `sealKey(id: Uint8Array<ArrayBufferLike>, recipients: readonly Uint8Array<ArrayBufferLike>[], signal?: AbortSignal | undefined)` → `Promise<{ key: GroupContentKey; capsules: Map<string, Uint8Array>; }>`
  - `openKey(from: Uint8Array<ArrayBufferLike>, id: Uint8Array<ArrayBufferLike>, capsule: Uint8Array<ArrayBufferLike>)` → `Promise<GroupContentKey>`
  - `release(from: Uint8Array<ArrayBufferLike>, id: Uint8Array<ArrayBufferLike>)` → `void`
  - `dropPeer(peer: Uint8Array<ArrayBufferLike>)` → `void`
  - `destroy()` → `void`
- [`GroupIdentity`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupSigningIdentity.ts#L35)
- [`GroupIntroductionContact`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupIntroduction.ts#L311)
  Admitted members can pass on a reusable group link. For a one-person introduction the backup receives only the guest verification key.
- [`GroupMessagePolicy`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupMessagePolicy.ts#L7)
- [`GroupOpening`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupOpenings.ts#L15)
- [`HeldSecrets`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L96)
  What a holder needs of a door's secrets, typed or derived from a link.
- [`IntroductionCarrier`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L49)
  One door of a room, as every carrier presents it (spec section 8).
  - `send(message: Uint8Array<ArrayBufferLike>)` → `Promise<void>`
  - `receive(signal: AbortSignal)` → `AsyncIterable<Uint8Array<ArrayBufferLike>>`
  - `close()` → `void`
- [`IntroductionLookup`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionLookup.ts#L6)
  What can be disclosed locally before the operator has seen this join.
- [`IntroductionOperator`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L5)
  The two participants can read these public hints before making any request.
- [`JoinSeat`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/joinSeat.ts#L23)
  - `own()` → `Promise<{ identity: GroupIdentity; certificate: RTCCertificate; }>`
- [`JoiningGroup`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L202)
- [`KeptDoor`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorKeeper.ts#L100)
  The door a keeper is for, as every member that knows of it sees it.
- [`KnownOperator`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L31)
- [`KnownPosition`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkAdmission.ts#L233)
  What an arrival held of the room before the door: a link's anchor, head and coordinator, or, for a returning member, the view it stored.
- [`KnownRoom`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkExchange.ts#L342)
  What a newcomer holds of the room before any link. The anchor: a link with an authority names it, and at the typed door the holder's signed hello does. The room id, the head and the coordinator when a link named them; a returning member's stored view names them too.
- [`LinkAddress`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/doorAdmission.ts#L1082)
  A link that names its room: one with an authority.
- [`LinkArrival`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomEntry.ts#L45)
  - `room(restored: { identity: GroupIdentity; certificate: RTCCertificate; })` → `Promise<DynamicGroup>`
- [`LinkDoor`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/linkDoor.ts#L43)
  A link's door: its keys, the key that proves its holder, and the record a holder presents in its hello.
- [`LinkJoin`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomEntry.ts#L73)
- [`LinkOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L213)
  - `onRecord(data: Uint8Array<ArrayBuffer>)` → `void`
  - `onFailure(message: string, problem?: VolunteerProblem | undefined)` → `void`
- [`LinkPath`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupLink.ts#L113)
  How one link may use an operator's relay: only a link between a member that entered through an operator's door and the coordinator that holds that door (operatorRelay.ts).
- [`LinkStep`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomEntry.ts#L42)
  Where a join by link is: `introducing` (the private introduction, with its own report), then, if the link's door is tried, the steps of any door (`finding`, `checking`, `confirming`, `waiting`, `retrying`). `retrying` is also an attempt of the whole entry that failed and is tried again, with its `problem`.
- [`LookupHint`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L19)
  Public role and operator identity. An invitation hint still needs its origin verified before the browser may contact the STUN endpoint.
- [`LookupIntroducer`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L30)
- [`MemberDigest`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupEnvelopeSession.ts#L50)
- [`OneRoomDoorKeys`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/oneRoomKeys.ts#L25)
- [`OperatorPair`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L12)
- [`OperatorService`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/introductionOperators.ts#L13)
- [`PaidRequest`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/hostedBlindChat.ts#L152)
- [`PrivateGroupContact`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L5)
- [`PrivateGroupGuestSeat`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L4)
- [`PrivateGroupRoster`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L12)
- [`PrivateGroupSeat`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/privateGroupRoster.ts#L3)
- [`PrivateOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomOptions.ts#L8)
- [`ProbeOutcome`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/dynamicGroupFailure.ts#L30)
  "answered": the member signed a reply through a neighbour or this tab reaches it, so it is still here. "unanswered": a complete round at this head got no reply; `evidence` holds two witnesses that lost their own link, when there were two. "inconclusive": no round could run or finish (another head, the coordinator as target, no neighbour, a group under four). It is never a reason to pause.
- [`RelayProblem`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L60)
- [`RendezvousPilot`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L44)
  The hosted introduction service: its stores, cadence and price.
- [`RollingAlive`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L46)
- [`RollingCertificate`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L178)
- [`RollingCertificateVerifier`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1283)
  - `addVote(raw: unknown)` → `Promise<void>`
  - `finish()` → `Promise<{ certificate: RollingCertificate; view: RollingView; }>`
- [`RollingChain`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L183)
- [`RollingChange`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L129)
  A change to the room, before its proposer recorded the state it makes.
- [`RollingDelegation`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L168)
- [`RollingDisconnect`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L330)
  A member's signed statement that its own authenticated direct link to `departed` dropped involuntarily at `lostAt`, bound to the current head. The coordinator attaches its own to a pause proposal, so a voter that never had a link to that member can still vote to pause its seat. It never justifies retiring a seat.
- [`RollingEpochContext`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L90)
- [`RollingGenesis`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L107)
- [`RollingGrant`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L118)
- [`RollingLeave`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L697)
- [`RollingLoss`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L45)
- [`RollingMember`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L15)
- [`RollingProbe`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupLiveness.ts#L27)
- [`RollingProposal`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L161)
  A proposed change. `state` is the SHA-512 digest of the room state the change makes (rollingGroupMembership.ts, `rollingStateDigest`): members check it before they vote and whenever they apply a certificate, and the head binds it, so a verifier can start at any head it trusts instead of the founding record.
- [`RollingReceipt`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L44)
- [`RollingSigner`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupKeys.ts#L15)
  - `sign(bytes: Uint8Array<ArrayBufferLike>)` → `Promise<string>`
- [`RollingStart`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L1152)
  What a proof that starts at a head carries of it: the digest of the change that made the head, and the room's state there. The head is the digest of the two ({@link rollingHead}), so whoever trusts the head can check the state and verify the changes that follow, without the changes before it.
- [`RollingText`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupDelivery.ts#L29)
- [`RollingView`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L187)
- [`RollingVote`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupRecords.ts#L162)
- [`RollingVoter`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupMembership.ts#L674)
  - `vote(view, proposal: RollingProposal, options?)` → `Promise<RollingVote>`
- [`RoomCallKind`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomCallMedia.ts#L2)
  Live room media stays in bounded memory. The capture device is acquired only on a user toggle.
- [`RoomCallState`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomCalls.ts#L23)
- [`RoomCryptoPolicy`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L36)
  A reviewed release's algorithms, by family.
- [`RoomEnvironment`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/environment.ts#L18)
  What a peer-hosted room needs from the application that runs it.
- [`RoomLookupPolicy`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L25)
- [`RoomLookupSession`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L78)
- [`RoomStepCode`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L72)
- [`RoomStepReport`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionProblems.ts#L79)
  One report of a room's progress, for a page to word. Each field is optional: an empty report means the step in progress has ended and there is nothing to show.
- [`SavedChatMessage`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupReload.ts#L40)
- [`SealedPart`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomContent.ts#L315)
  One recipient's share of a sealed record.
- [`SignedRoomLookup`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/roomLookup.ts#L77)
- [`SigningAlgorithm`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/signing.ts#L9)
- [`Stage`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L21)
- [`StageEvent`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/connectionTimeline.ts#L22)
- [`TextBoard`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/textBoard.ts#L49)
  Every reader sees the same sequence of opaque cells. Only a position in the public feed goes into the URL. The operator can see IPs, sizes and timing. Even a short page can have a successor. Continue until an empty page.
  - `post(cell: Uint8Array<ArrayBuffer>, signal: AbortSignal)` → `Promise<void>`
  - `read(after: bigint, signal: AbortSignal)` → `Promise<Row[]>`
- [`VaultClaim`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupReload.ts#L50)
  What opens a vault again, once: its row, the row's current claim, the key that unseals its identity (hex), and until when (milliseconds since 1970). A page keeps it only where a reload of the same tab finds it.
- [`VaultLifetime`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/groupReload.ts#L59)
  How long a page lets a reload take: the vault's rows live this long, from their creation and from each `renew`.
- [`VolunteerContact`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L18)
- [`VolunteerDescription`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L17)
- [`VolunteerEndpoint`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L263)
  - `pinPeer(contact: VolunteerContact)` → `void`
  - `answerOffer(offer: VolunteerDescription)` → `Promise<VolunteerDescription>`
  - `connect()` → `Promise<VolunteerExchange>`
  - `close()` → `void`
- [`VolunteerEndpointStatus`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L34)
- [`VolunteerExchange`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L272)
  One authenticated group invitation in one direction and its answer in the other.
  - `send(value: string)` → `Promise<void>`
  - `receive()` → `Promise<string>`
  - `close()` → `void`
- [`VolunteerOptions`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L50)
- [`VolunteerProblem`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L47)
  Why a volunteer's introduction ended: `expired` (its time ran out), `unreachable` (an endpoint did not reach the volunteer within 20 s), `limit` (the volunteer's byte or record limit was reached), `buffer` (the volunteer could not forward a record: its connection to the other person held too much unsent data), `link` (the guest's direct connection to the volunteer closed before it started), or `failed` (anything else).
- [`VolunteerRelay`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerTransport.ts#L120)
  - `createOffer(role: VolunteerRole)` → `Promise<VolunteerDescription>`
  - `acceptAnswer(role: VolunteerRole, description: VolunteerDescription)` → `Promise<void>`
  - `close()` → `void`
- [`VolunteerRole`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L16)
- [`VolunteerStatus`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/volunteerChannels.ts#L24)
- [`VoteCheckpoint`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/rollingGroupContext.ts#L35)

## `@p2party/rooms/words`

### Functions

- [`suggestRoomWords(prefix: string, limit?: number)`](https://github.com/p2party/p2party-js/blob/rooms-v0.1.10/packages/rooms/src/words.ts#L5) → `string[]`
  Complete words from the local invitation dictionary. Match one word at the cursor, retaining protocol order and leaving free-form names valid.
