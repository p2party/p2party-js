# @p2party/session API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/session`

### Functions

- [`contactProofBytes(suite: "ML-DSA-65" | "SLH-DSA-SHA2-192s")`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L91) → `number`
- [`createConfirmedFileSender(channel: ConfirmedMessageChannel, messageId: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L576) → `Promise<ConfirmedFileSender>`
  A file is one logical message for each recipient. A fresh key for that recipient encrypts all its writes. The header uses a separate AEAD domain and consumes exactly one freshly confirmed exchange.
- [`createFileCodec(options?: SessionCryptoOptions | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L384)
  Use room file cells on an application-supplied authenticated ordered carrier.
- [`createSession(options: CreateSessionOptions)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L1396) → `Promise<P2PartySession>`
- [`generateContactSigningKey(suite: "ML-DSA-65" | "SLH-DSA-SHA2-192s", provider: ContactSignatureProvider)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactSignature.ts#L105) → `Promise<ContactSigningKey>`
  Fresh key for an unlinkable group, invitation or pair.
- [`generateSessionAgreementKey(options?: SessionCryptoOptions | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L413) → `Promise<SessionAgreementKey>`
- [`generateSessionIdentity(options?: GenerateSessionIdentityOptions)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L420) → `Promise<GeneratedSessionIdentity>`
- [`isContactPqSuite(name: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L17) → `boolean`
- [`isContactProofHex(value: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L95) → `boolean`
- [`isHandshakePayloadForStep(payload: Uint8Array<ArrayBufferLike>, step: HandshakeStep, pqMode?: PqMode, tagBase?: number)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/handshakeFrame.ts#L78) → `boolean`
  Fail-closed pre-auth framing check used before a payload enters a handshake inbox. The crypto core repeats this check when parsing each flight.
- [`isSigningProofHex(proof: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L137) → `boolean`
- [`loadSessionCrypto(options?: SessionCryptoOptions | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L363) → `Promise<LibCrypto>`
  The session's cryptography module: built from `wasmBinary` when given (and those bytes handed to the HQC worker), otherwise from the loader.
- [`openConfirmedFileReceiver(channel: ConfirmedMessageChannel, header: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L615) → `Promise<ConfirmedFileReceiver>`
- [`openConfirmedMessageChannel(module: LibCrypto, exporter: Uint8Array<ArrayBufferLike>, initiator: boolean, policy: ConfirmedMessagePolicy)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L477) → `Promise<ConfirmedMessageChannel>`
  Internal constructor. Only the authenticated handshake supplies the exporter.
- [`readSigningIdentityId(value: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L75) → `{ publicKey: string; credential?: ContactCredential; } | undefined`
- [`restoreContactSigningKey(words: string, password: string | undefined, suite: "ML-DSA-65" | "SLH-DSA-SHA2-192s", provider: ContactSignatureProvider, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactSignature.ts#L117) → `Promise<ContactSigningKey>`
  Apply the SDK's checked mnemonic and Argon2id derivation, then derive an independent signing key. A different suite gives a different fingerprint.
- [`restoreSession(snapshot: Uint8Array<ArrayBufferLike>, crypto?: SessionCryptoOptions | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L1586) → `Promise<P2PartySession>`
- [`setAllowedIdentitySigningSuites(suites: readonly IdentitySigningSuite[])`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L111) → `void`
  Apply an application policy to subsequent authentication attempts. An empty set suspends authentication.
- [`signContactDigest(use: "group" | "session" | "login", local: ContactSigningKey, digest: Uint8Array<ArrayBufferLike>, provider: ContactSignatureProvider)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactSignature.ts#L223) → `Promise<Uint8Array<ArrayBuffer>>`
- [`signingIdentityId(key: string | ContactCredential)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L64) → `string`
  Distinct wire namespaces prevent a compact routing key from authorizing a fingerprint that was pinned under a post-quantum signing suite.
- [`verifyContactDigest(use: "group" | "session" | "login", received: Uint8Array<ArrayBufferLike>, peer: ContactCredential, digest: Uint8Array<ArrayBufferLike>, provider: ContactSignatureProvider)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactSignature.ts#L251) → `Promise<void>`
- [`verifyIdentityCrossSig(x25519Pub: Uint8Array<ArrayBufferLike>, crossSig: Uint8Array<ArrayBufferLike>, ed25519Pub: Uint8Array<ArrayBufferLike>, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identityCrossSig.ts#L47) → `Promise<boolean>`
  Verify a cross-signature against the peer's pinned Ed25519 identity pub.

### Classes

- [`SessionReplayError`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L198)
  `decrypt()` rejects with this when the session cannot open the message again: it already returned it (a replay or a duplicate delivery), or the bounded skip window evicted the message's skipped key before it arrived. The check covers the current receiving chain and the most recent superseded ones. Nothing is committed and the session stays usable.

### Values

- [`CONFIRMED_FILE_WRITE_OVERHEAD`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L546)
- [`HANDSHAKE_STEP`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/handshakeFrame.ts#L15)
  Internal handshake sub-frame tags carried inside FRAME_TYPE_HANDSHAKE. The tag byte is also the causal step number.
- [`MAX_FILE_WRITE`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/fileCodec.ts#L22)
- [`MAX_HANDSHAKE_PAYLOAD_LENGTH`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/handshakeFrame.ts#L53)
  Source-derived upper bound across every step and supported room PQ mode.
- [`MAX_SESSION_HANDSHAKE_FRAME_BYTES`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/handshakeFrame.ts#L60)
  Maximum SDK payload a transport can receive, including an optional pinned signing proof.
- [`SESSION_CELL_PLAINTEXT_BYTES`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L182)
  The plaintext one uniform cell carries: an `encrypt` of at most this many bytes returns exactly one frame.
- [`VERSION`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/version.ts#L4)
  This package's version, as its package.json gives it.
- [`contactSuites`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L2)
  Native suite numbers and canonical byte widths from the p2party native signer.

### Types

- [`AuthenticatedRoomControl`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L25)
- [`ConfirmedFileReceiver`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L538)
  - `openWrite(index: number, packet: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBuffer>>`
  - `destroy()` → `void`
- [`ConfirmedFileSender`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L531)
  - `sealWrite(index: number, write: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `destroy()` → `void`
- [`ConfirmedMessageChannel`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L41)
  - `prepare()` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `sealRoomControl(kind, bytes: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `openRoomControl(packet: Uint8Array<ArrayBufferLike>)` → `Promise<AuthenticatedRoomControl>`
  - `acceptControl(frame: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike> | null>`
  - `seal(messageId: Uint8Array<ArrayBufferLike>, plaintext: Uint8Array<ArrayBufferLike>)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `open(packet: Uint8Array<ArrayBufferLike>)` → `Promise<{ messageId: Uint8Array; plaintext: Uint8Array; }>`
  - `destroy()` → `Promise<void>`
- [`ConfirmedMessagePolicy`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L32)
  Values come from the locally verified room policy and membership. All digests are 64 bytes. Member digests designate logical peers, including on coordinator-routed transports. An epoch change requires a fresh handshake.
- [`ConfirmedMessageSuite`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L12)
- [`ContactCredential`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L20)
- [`ContactPqSuite`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L16)
- [`ContactSignatureProvider`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L29)
  - `openNativeKey(suite: number, seed: Uint8Array<ArrayBufferLike>)`
  - `verifyNativeSignature(suite: number, signature: Uint8Array<ArrayBufferLike>, digest: Uint8Array<ArrayBufferLike>, publicKey: Uint8Array<ArrayBufferLike>, context: Uint8Array<ArrayBufferLike>)` → `boolean`
- [`ContactSigningKey`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L25)
- [`CreateSessionOptions`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L244)
- [`EncryptedSessionMessage`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L258)
- [`FileProgress`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/fileCodec.ts#L23)
- [`GenerateSessionIdentityOptions`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L325)
- [`GeneratedSessionIdentity`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L220)
- [`HandshakeStep`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/handshakeFrame.ts#L21)
- [`HandshakeTransport`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/handshakeCore.ts#L187)
  - `send(bytes: Uint8Array<ArrayBufferLike>)` → `void | Promise<void>`
  - `recv()` → `Promise<Uint8Array<ArrayBufferLike>>`
- [`IdentitySigningSuite`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L106)
- [`LocalSessionIdentity`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L208)
- [`P2PartySession`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L276)
  - `createConfirmedMessageChannel(policy: ConfirmedMessagePolicy)` → `Promise<ConfirmedMessageChannel>`
  - `encrypt(plaintext: Uint8Array<ArrayBufferLike>)` → `Promise<EncryptedSessionMessage>`
  - `decrypt(message: EncryptedSessionMessage)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `exportSecret(label: string)` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `prepareHealing()` → `Promise<SessionControlOutput>`
  - `acceptControlFrame(frame: Uint8Array<ArrayBufferLike>)` → `Promise<SessionControlOutput>`
  - `pendingControl()` → `Promise<Uint8Array<ArrayBufferLike> | null>`
  - `serialize()` → `Promise<Uint8Array<ArrayBufferLike>>`
  - `destroy()` → `Promise<void>`
- [`PqMode`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/pqMode.ts#L13)
  The post-quantum mode of a session: the one authenticated hybrid bootstrap suite a room fixes for every edge in it. Peers never negotiate, downgrade, or fall back: a policy mismatch changes the transcript and makes the handshake fail closed.
- [`RoomControlKind`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/confirmedMessageChannel.ts#L24)
- [`SessionAgreementKey`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L216)
- [`SessionAuth`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L241)
- [`SessionChannelBinding`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L224)
- [`SessionContactAuthentication`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L46)
- [`SessionControlOutput`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L271)
  One exact sealed sparse-PQ control cell to dispatch after the caller has persisted the mutated session, plus whether a durable write is required before sending (false for an exact duplicate response).
- [`SessionCryptoOptions`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/session.ts#L230)

## `@p2party/session/identity`

### Functions

- [`createRecoverableIdentity(options?: CreateRecoverableIdentityOptions | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identity.ts#L111) → `Promise<CreatedRecoverableIdentity>`
  Replace the current identity with a freshly generated, recoverable one and return the phrase that restores it.
- [`getIdentityBackupStatus()`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identity.ts#L135) → `Promise<IdentityBackupStatus>`
  Whether the stored identity can be backed up at all.
- [`purgeIdentity()`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/purge.ts#L44) → `Promise<void>`
  Delete the stored identity alone: the signing key and the record of how it was made. Everything else p2party stores stays: the identity database's wrapping key, and what the rooms keep (`purge()` of `@p2party/rooms` deletes all of it). Every step runs even when an earlier one fails; the failures reject together.
- [`restoreIdentityFromMnemonic(mnemonic: string, password?: string | undefined, signingSuite?: IdentitySigningSuite | undefined)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identity.ts#L86) → `Promise<RestoredIdentity>`
  Adopt the identity a recovery phrase encodes, in place of the current one.
- [`setAllowedIdentitySigningSuites(suites: readonly IdentitySigningSuite[])`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L111) → `void`
  Apply an application policy to subsequent authentication attempts. An empty set suspends authentication.
- [`setContactSignatureProvider(source: ProviderSource)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactSignature.ts#L37) → `void`
  Named rooms resolve the application's native signer only for a PQ identity.
- [`setWasmSourceUrl(source: string | URL)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/crypto/src/wasmLoader.ts#L110) → `void`
  Point the browser root at a self-hosted copy of this release's exact WASM: an https: URL, a URL on the page's own origin whatever its scheme, or a plain http: URL on a loopback host. data:, blob:, javascript: and file: URLs are refused. The build-pinned SHA-512 is still enforced. Configure once, before connect() or any other operation first loads cryptography.
- [`validateMnemonicWords(words: string)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/crypto/src/mnemonic.ts#L289) → `MnemonicValidation`
  Everything about a recovery phrase that can be checked without hashing: word count and membership of the wordlist. Synchronous, so a form can call it on every keystroke and tell the user which word they mistyped.

### Classes

- [`DatabaseUnavailableError`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/db/dbErrors.ts#L6)
  The database cannot serve requests at all.
- [`DatabaseUpgradeBlockedError`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/db/dbErrors.ts#L25)
  This version's database upgrade is blocked by another open tab of this site running an older version, which keeps its connection open. Close the other tabs of this site and reload.
- [`DatabaseWorkerError`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/db/dbErrors.ts#L11)
  The database worker stopped, or never started: it failed, one of its replies was unreadable, or there is no Worker here (Node, a server-side render) or the page may not start one.
- [`InvalidRecoveryPhraseError`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identityRestore.ts#L24)
  A recovery phrase that cannot derive an identity: an unknown word, the wrong number of words, or a failed checksum. Typed so a caller can tell a mistyped phrase apart from a storage or transport failure and keep the user in the form instead of showing them a purge.
- [`StorageFailedError`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/db/dbErrors.ts#L65)
  A purge left a received file on disk: the browser refused to remove it. - `failures` lists every file or room directory that is still there, each with the browser's error for it (an `Error` with the `name` and `message` the browser threw). - `cause` is the browser's error itself when one entry was left, and what the purge's steps threw otherwise, usually an AggregateError. Both hold on the page for an error raised in the database worker. An error's class, cause and fields do not survive the worker boundary, so the worker sends each entry's path and the name and message of the browser's error as data (SerializedStorageFailure) and the client rebuilds them. The rebuilt errors are plain `Error`s carrying that name and message, not the browser's own DOMException objects.

### Values

- [`p2party`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identity.ts#L143)

### Types

- [`ContactSignatureProvider`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L29)
  - `openNativeKey(suite: number, seed: Uint8Array<ArrayBufferLike>)`
  - `verifyNativeSignature(suite: number, signature: Uint8Array<ArrayBufferLike>, digest: Uint8Array<ArrayBufferLike>, publicKey: Uint8Array<ArrayBufferLike>, context: Uint8Array<ArrayBufferLike>)` → `boolean`
- [`CreateRecoverableIdentityOptions`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identityRestore.ts#L61)
- [`CreatedRecoverableIdentity`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identityRestore.ts#L73)
- [`FileExtension`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/protocol/src/messageTypes.ts#L195)
- [`FileRemovalFailure`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/db/dbErrors.ts#L40)
  One received file, or a room's directory of them, a purge left on disk.
- [`IdentityBackupStatus`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identity.ts#L117)
  What the current account key is, and whether a phrase can reproduce it.
- [`IdentityDerivation`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/db/types.ts#L34)
  How the current account signing identity came into being. "mnemonic" means it was derived from a recovery phrase and can therefore be reproduced from one; "random" means it was generated from a random seed and is unrecoverable. Non-secret: it says nothing about the phrase or the key, only about whether a backup is possible at all.
- [`IdentitySigningSuite`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L106)
- [`MimeType`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/protocol/src/messageTypes.ts#L129)
- [`MnemonicValidation`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/crypto/src/mnemonic.ts#L38)
  The result of a mnemonic check, shaped for a form field: `reason` is a displayable sentence naming the first problem found, and is absent when the phrase is usable.
- [`RestoredIdentity`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/identityRestore.ts#L57)
  What a caller needs to show the user, and nothing that could identify them further.

## `@p2party/session/contact-verifier`

### Functions

- [`checkContactProof(use: "group" | "session" | "login", received: Uint8Array<ArrayBufferLike>, peer: ContactCredential, digest: Uint8Array<ArrayBufferLike>, verify: NativeVerify)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactVerifier.ts#L53) → `Promise<boolean>`
  Verify the suite, the pinned full-key commitment and the purpose-bound signature. Native verifier failures propagate separately from a negative cryptographic verdict.
- [`contactProofBytes(suite: "ML-DSA-65" | "SLH-DSA-SHA2-192s")`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L91) → `number`
- [`fingerprint(suite: "ML-DSA-65" | "SLH-DSA-SHA2-192s", pub: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactVerifier.ts#L38) → `Promise<string>`
- [`isContactPqSuite(name: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L17) → `boolean`
- [`isContactProofHex(value: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L95) → `boolean`
- [`isSigningProofHex(proof: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L137) → `boolean`
- [`proofContext(use: "group" | "session" | "login")`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactVerifier.ts#L32) → `Uint8Array<ArrayBufferLike>`
- [`readSigningIdentityId(value: unknown)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L75) → `{ publicKey: string; credential?: ContactCredential; } | undefined`
- [`signingIdentityId(key: string | ContactCredential)`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L64) → `string`
  Distinct wire namespaces prevent a compact routing key from authorizing a fingerprint that was pinned under a post-quantum signing suite.

### Values

- [`contactSuites`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L2)
  Native suite numbers and canonical byte widths from the p2party native signer.

### Types

- [`ContactCredential`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L20)
- [`ContactPqSuite`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L16)
- [`IdentitySigningSuite`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactIdentity.ts#L106)
- [`ProofUse`](https://github.com/p2party/p2party-js/blob/session-v0.1.1/packages/session/src/contactVerifier.ts#L31)
