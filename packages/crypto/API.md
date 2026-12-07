# @p2party/crypto API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/crypto`

### Functions

- [`acquireMessageHqc(module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/messageKemWorker.ts#L146)
  A small pool of workers per actual binary serves all active rooms, so decapsulations for different senders run in parallel. Each caller keeps its own ordering: callers await every operation, and per-sender order comes from their locks, not from the pool. The workers receive the already-loaded WASM from this process, so enabling them contacts no operator.
- [`argon2(mnemonic: string, salt?: Uint8Array<ArrayBufferLike> | undefined, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L80) → `Promise<Uint8Array<ArrayBufferLike>>`
  Derive an argon2id seed from a passphrase.
- [`argon2Module(wasmBinary: ArrayBuffer | Uint8Array<ArrayBufferLike>, password: string)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L406) → `Promise<LibCrypto>`
  A libcrypto instance with Argon2id's 64 MiB, built from given bytes.
- [`bytesEqual(left: Uint8Array<ArrayBufferLike>, right: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/uint8array.ts#L32) → `boolean`
  Whether two byte arrays hold the same bytes, in a time that depends on their length only: every byte is compared, whatever the first difference. Arrays of different lengths are unequal at once.
- [`captureConsistentEd25519KeyMaterial(options: CaptureConsistentEd25519KeyMaterialOptions)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ownedEd25519KeyMaterial.ts#L39) → `Promise<OwnedEd25519KeyMaterial>`
  Own a 64-byte Ed25519 secret before the first await and verify its public suffix by deriving the key pair from its seed.
- [`cpaceFinish(params: CpaceFinishParams, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/cpace.ts#L241) → `Uint8Array<ArrayBufferLike>`
  Finish draft-21 CPace and return only ISK. The intermediate shared point K never enters JavaScript and is wiped in WASM before return, as required by draft §10.3.
- [`cpaceStart(generator: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/cpace.ts#L178) → `{ y: Uint8Array; Y: Uint8Array; }`
  y <- uniform non-zero ristretto255 scalar; Y = y*G.
- [`createMlKem768X25519Backend(module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hybridKem.ts#L435) → `MlKem768X25519Backend`
- [`createMlKemBackend(module: LibCrypto, suite: Readonly<MlKemSuiteDescriptor<P>>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L726) → `DeterministicMlKemBackend<P>`
- [`deriveGenerator(pin: Uint8Array<ArrayBufferLike>, sid: Uint8Array<ArrayBufferLike>, channelInput: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/cpace.ts#L129) → `Uint8Array<ArrayBufferLike>`
  CPACE-RISTR255-SHA512 generator from draft-irtf-cfrg-cpace-21:
- [`deriveHpkeRecipientKeyPair(ikm: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hpke.ts#L726) → `Promise<MlKemKeyPair>`
  HPKE KEM DeriveKeyPair mapping used by the official conformance vectors. The pair profile restricts IKM to one exact 32-byte seed.
- [`fillRandomBytesInto(destination: Uint8Array<ArrayBufferLike>, fill?: (temporary: Uint8Array<ArrayBuffer>) => void)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/random.ts#L55) → `void`
  Fill any Uint8Array — including a view into WebAssembly.Memory — without handing its backing buffer to WebCrypto.
- [`generateMnemonic(strength?: 512 | 128 | 160 | 192 | 224 | 256 | 288 | 320 | 352 | 384 | 416 | 448 | 480)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L161) → `Promise<string>`
  Generates a sequence of words chosen from a prespecified wordlist that represents a random seed that can be translated later into a cryptographic keypair. With a strength of 128 bits of entropy you get 12 words. In every additional step you get 3 more words. The maximum is set to 512 bits of entropy, or 48 words!
- [`getMerkleProof(treeHashes: Uint8Array<ArrayBufferLike>, elementHash: Uint8Array<ArrayBufferLike>, module?: LibCrypto | undefined, proofFixedLen?: number | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/merkle.ts#L119) → `Promise<Uint8Array<ArrayBufferLike>>`
- [`getMerkleRoot(treeHashes: Uint8Array<ArrayBufferLike>, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/merkle.ts#L31) → `Promise<Uint8Array<ArrayBufferLike>>`
- [`getMlKemSuite(parameterSet: P)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L118) → `Readonly<MlKemSuiteDescriptor<P>>`
- [`hashFileStreaming(file: File, module: LibCrypto, signal?: AbortSignal | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hashStream.ts#L28) → `Promise<Uint8Array<ArrayBufferLike>>`
  Compute the plain SHA-512 of a File incrementally: read it one HASH_WINDOW_BYTES slice at a time (O(1) memory — the whole file is never resident) and feed each slice to the WASM streaming hash in HASH_WASM_CHUNK_BYTES sub-chunks (the WASM heap buffer is tiny and fixed, since the merkle module's memory cannot grow). The result is byte-identical to `crypto.subtle.digest("SHA-512", <whole file>)` (plain SHA-512, no domain separation), so it drops in for the previous whole-file-in-RAM digest.
- [`hashMerkleLeafWasm(chunk: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/leafHash.ts#L24) → `Uint8Array<ArrayBufferLike>`
  Domain-separated Merkle leaf hash computed in **libsodium (C)**: `SHA-512(0x00 ‖ chunk)`, byte-identical to the WebCrypto `hashMerkleLeaf` above and to the C `receive_message_with_key` leaf (pake_ratchet.c). Synchronous — the WASM SHA-512 runs inline (init → update(0x00 ‖ chunk) → final). Used on the RECEIVE path (Merkle verification + the receipt token) so every leaf hash there is libsodium rather than browser crypto. `module` must expose `_sha512_init/update/final` + `_malloc/_free` (the main crypto module).
- [`hkdfExpand(prk: Uint8Array<ArrayBufferLike>, info: Uint8Array<ArrayBufferLike>, outLen: number, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hkdf.ts#L62) → `Uint8Array<ArrayBufferLike>`
- [`hkdfExtract(salt: Uint8Array<ArrayBufferLike>, ikm: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hkdf.ts#L9) → `Uint8Array<ArrayBufferLike>`
- [`hkdfSha512Expand(prk: Uint8Array<ArrayBufferLike>, info: Uint8Array<ArrayBufferLike>, length: number)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/webCryptoSha512.ts#L110) → `Promise<Uint8Array<ArrayBufferLike>>`
  RFC 5869 HKDF-Expand with SHA-512.
- [`hkdfSha512Extract(salt: Uint8Array<ArrayBufferLike>, ikm: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/webCryptoSha512.ts#L88) → `Promise<Uint8Array<ArrayBufferLike>>`
  RFC 5869 HKDF-Extract with SHA-512.
- [`hmacSha512(key: Uint8Array<ArrayBufferLike>, message: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/webCryptoSha512.ts#L55) → `Promise<Uint8Array<ArrayBufferLike>>`
  HMAC-SHA-512 over synchronous snapshots of `key` and `message`.
- [`joinBytes(...parts: readonly Uint8Array<ArrayBufferLike>[])`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/uint8array.ts#L9) → `Uint8Array<ArrayBuffer>`
  The parts, in order, in one new array. A part that is not a Uint8Array throws a TypeError.
- [`keyPairFromMnemonic(mnemonic: string, password?: string | undefined, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L363) → `Promise<SignKeyPair>`
  Generates an Ed25519 key pair from the provided mnemonic. Optionally, you can strenthen the generation with a password. The mnemonic is converted into a seed through the use of argon2id. The password is used as a salt for argon2id. From the generated seed we extract the key pair.
- [`keyPairFromSeed(seed: Uint8Array<ArrayBufferLike>, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ed25519.ts#L67) → `Promise<SignKeyPair>`
- [`libcrypto(moduleOverrides?: Partial<LibCrypto> | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/libcrypto.d.ts#L183) → `Promise<LibCrypto>`
- [`newKeyPair(module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ed25519.ts#L20) → `Promise<SignKeyPair>`
- [`newX25519KeyPair(module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/x25519.ts#L102) → `Promise<X25519KeyPair>`
  Async, optional-module wrapper over `x25519Keypair`, mirroring `ed25519.newKeyPair`: self-loads a LibCrypto module (sizing its own fixed 2 MiB heap) when none is passed, so identity-generation call sites can mint the dedicated X25519 identity keypair the same way they call `newKeyPair()`. The keypair is random (`_x25519_keypair` draws its own entropy); `x25519Keypair` copies the secret out and zero-frees the wasm scratch.
- [`randomBytes(length: number)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/random.ts#L30) → `Uint8Array<ArrayBuffer>`
  `length` fresh random bytes, of any length: filled 65,536 bytes at a time, the most `getRandomValues` fills in one call.
- [`randomBytesToString(len: number, withAlphabetSmall?: boolean, withAlphabetCapital?: boolean, withNumbers?: boolean)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/utils.ts#L47) → `Promise<string>`
- [`randomNumberInRange(min: number, max: number)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/utils.ts#L5) → `Promise<number>`
- [`secureRandomUint32()`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/random.ts#L10) → `number`
  Supply Emscripten/libsodium with one Web Crypto backed unsigned word.
- [`selectMessageMlKem(module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/nativeMessageMlKem.ts#L38)
  The ephemeral confirmed channel never serializes a KEM key. Native and pinned WASM peers exchange identical FIPS 203 public keys and ciphertexts.
- [`setWasmSourceUrl(source: string | URL)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/wasmLoader.ts#L110) → `void`
  Point the browser root at a self-hosted copy of this release's exact WASM: an https: URL, a URL on the page's own origin whatever its scheme, or a plain http: URL on a loopback host. data:, blob:, javascript: and file: URLs are refused. The build-pinned SHA-512 is still enforced. Configure once, before connect() or any other operation first loads cryptography.
- [`setupHpkePskRecipient(options: HpkePskRecipientOptions)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hpke.ts#L705) → `Promise<HpkeRecipientContext>`
  RFC 9180 SetupPSKR for the fixed pair-bootstrap suite.
- [`setupHpkePskSender(options: HpkePskSenderOptions)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hpke.ts#L570) → `Promise<HpkePskSenderSetup>`
  RFC 9180 SetupPSKS for the fixed pair-bootstrap suite.
- [`sha512(input: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/webCryptoSha512.ts#L39) → `Promise<Uint8Array<ArrayBuffer>>`
  SHA-512 over a synchronous snapshot of `input`: the one SHA-512 digest of every
- [`sign(message: Uint8Array<ArrayBufferLike>, secretKey: Uint8Array<ArrayBufferLike>, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ed25519.ts#L176) → `Promise<Uint8Array<ArrayBufferLike>>`
- [`snapshotByteInput(value: unknown, label: string, constraints?: ByteInputConstraints)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/byteInput.ts#L69) → `Uint8Array<ArrayBufferLike>`
  Take an ordinary, owned snapshot of borrowed bytes before a WASM boundary.
- [`validateMlKem768X25519PublicKey(publicKey: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hybridKem.ts#L87) → `void`
  Validate one suite-1 hybrid encapsulation key without performing a second ML-KEM encapsulation.
- [`validateMnemonicPhrase(words: string)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L325) → `Promise<MnemonicValidation>`
  The full check: `validateMnemonicWords` plus the checksum, reported in the same shape so a form can show one message wherever the phrase went wrong.
- [`validateMnemonicWords(words: string)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L289) → `MnemonicValidation`
  Everything about a recovery phrase that can be checked without hashing: word count and membership of the wordlist. Synchronous, so a form can call it on every keystroke and tell the user which word they mistyped.
- [`verify(message: Uint8Array<ArrayBufferLike>, signature: Uint8Array<ArrayBufferLike>, publicKey: Uint8Array<ArrayBufferLike>, module?: LibCrypto | undefined)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ed25519.ts#L233) → `Promise<boolean>`
- [`wasmLoader(wasmMemory: WebAssembly.Memory)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/wasmLoader.ts#L180) → `Promise<LibCrypto>`
- [`wipeOwnedEd25519KeyMaterial(material: OwnedEd25519KeyMaterial)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ownedEd25519KeyMaterial.ts#L70) → `void`
- [`x25519Dh(secretKey: Uint8Array<ArrayBufferLike>, publicKey: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/x25519.ts#L111) → `Uint8Array<ArrayBufferLike>`
- [`x25519Keypair(module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/x25519.ts#L56) → `X25519KeyPair`
- [`x25519PublicFromSecret(secretKey: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/x25519.ts#L172) → `Uint8Array<ArrayBufferLike>`
  Derive an X25519 public key by scalar-multiplying the RFC 7748 u=9 base point. The canonical base point stays module-owned so callers cannot mutate protocol input shared by later derivations.
- [`xchacha20Poly1305Open(module: LibCrypto, key: Uint8Array<ArrayBufferLike>, nonce: Uint8Array<ArrayBufferLike>, ciphertextAndTag: Uint8Array<ArrayBufferLike>, associatedData: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/xchacha20poly1305.ts#L84) → `Uint8Array<ArrayBufferLike> | null`
  Open `ciphertext || tag`, returning null on authentication failure.
- [`xchacha20Poly1305Seal(module: LibCrypto, key: Uint8Array<ArrayBufferLike>, nonce: Uint8Array<ArrayBufferLike>, plaintext: Uint8Array<ArrayBufferLike>, associatedData: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/xchacha20poly1305.ts#L67) → `Uint8Array<ArrayBufferLike>`
  Seal to XChaCha20-Poly1305 `ciphertext || 16-byte tag`.
- [`xchacha20poly1305Open(key: Uint8Array<ArrayBufferLike>, nonce: Uint8Array<ArrayBufferLike>, associatedData: Uint8Array<ArrayBufferLike>, ciphertextAndTag: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/carrierAead.ts#L81) → `Uint8Array<ArrayBufferLike> | null`
  Returns null on authentication failure.
- [`xchacha20poly1305Seal(key: Uint8Array<ArrayBufferLike>, nonce: Uint8Array<ArrayBufferLike>, associatedData: Uint8Array<ArrayBufferLike>, plaintext: Uint8Array<ArrayBufferLike>, module: LibCrypto)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/carrierAead.ts#L52) → `Uint8Array<ArrayBufferLike>`
- [`zeroFree(module: LibCrypto, view: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/zeroFree.ts#L11) → `void`
  Wipe a secret-bearing WASM buffer before returning it to the allocator.

### Classes

- [`AsyncMutex`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mutex.ts#L15)
  A simple async mutex for serializing access to shared resources.
  - `acquire()` → `Promise<void>`
  - `release()` → `void`
  - `isIdle()` → `boolean`
  - `whenIdle()` → `Promise<void>`
  - `runExclusive(fn: () => Promise<T>)` → `Promise<T>`
- [`ByteReader`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/byteCodec.ts#L117)
  - `take(count: number, at?: string)` → `Uint8Array<ArrayBuffer>`
  - `u8(at?: string)` → `number`
  - `u16(at?: string)` → `number`
  - `u32(at?: string)` → `number`
  - `u64(at?: string)` → `bigint`
  - `destroy()` → `void`
- [`ByteWriter`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/byteCodec.ts#L27)
  - `bytes(value: Uint8Array<ArrayBufferLike>)` → `void`
  - `u8(value: number)` → `void`
  - `u16(value: number)` → `void`
  - `u32(value: number)` → `void`
  - `u64(value: bigint)` → `void`
  - `finish()` → `Uint8Array<ArrayBuffer>`
- [`HybridKemInvalidCiphertextError`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hybridKem.ts#L58)
  A correctly framed peer ciphertext is not a valid ciphertext for this hybrid KEM. Infrastructure and local-key failures use their original errors.
- [`HybridKemInvalidPublicKeyError`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hybridKem.ts#L70)
  A correctly framed hybrid encapsulation key failed FIPS 203's ML-KEM modulus check or X25519 low-order-point validation.
- [`Sha512Stream`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/sha512Stream.ts#L198)
  - `update(data: Uint8Array<ArrayBufferLike>)` → `Sha512Stream`
  - `digest()` → `Uint8Array<ArrayBufferLike>`

### Values

- [`ENGLISH_WORDLIST`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L21)
  The BIP39 English wordlist of mnemonics and of room words.
- [`HPKE_HKDF_SHA512_KDF_ID`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hpkeSuite.ts#L16)
- [`HPKE_MLKEM768_X25519_SUITE`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hpkeSuite.ts#L29)
- [`MLKEM768_X25519_SUITE`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hybridKemSuite.ts#L14)
- [`VERSION`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/version.ts#L4)
  This package's version, as its package.json gives it.
- [`crypto_aead_chacha20poly1305_ietf_ABYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L21)
- [`crypto_aead_chacha20poly1305_ietf_KEYBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L17)
- [`crypto_aead_chacha20poly1305_ietf_NPUBBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L19)
- [`crypto_aead_xchacha20poly1305_ietf_ABYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L30)
- [`crypto_aead_xchacha20poly1305_ietf_KEYBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L26)
- [`crypto_aead_xchacha20poly1305_ietf_NPUBBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L28)
- [`crypto_hash_sha512_BYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L4)
- [`crypto_scalarmult_curve25519_BYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L45)
- [`crypto_scalarmult_curve25519_SCALARBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L47)
- [`crypto_sign_ed25519_BYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L9)
- [`crypto_sign_ed25519_PUBLICKEYBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L11)
- [`crypto_sign_ed25519_SECRETKEYBYTES`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L13)
- [`messageKemWorkerBytes`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/messageKemWorkerBytes.ts#L5)

### Types

- [`ByteFailure`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/byteCodec.ts#L23)
  Throws the caller's error for a refusal; never returns.
- [`ByteInputConstraints`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/byteInput.ts#L1)
- [`ByteRefusal`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/byteCodec.ts#L14)
  What a ByteWriter or ByteReader refuses.
- [`LibCrypto`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/libcrypto.d.ts#L3)
  - `_crypto_init()` → `number`
  - `_keypair(public_key: number, secret_key: number)` → `number`
  - `_keypair_from_seed(public_key: number, secret_key: number, seed: number)` → `number`
  - `_keypair_from_secret_key(public_key: number, secret_key: number)` → `number`
  - `_sign(DATA_LEN: number, data: number, secret_key: number, signature: number)` → `number`
  - `_verify(DATA_LEN: number, data: number, public_key: number, signature: number)` → `number`
  - `_get_merkle_root(LEAVES_LEN: number, leaves_hashed: number, root: number)` → `number`
  - `_get_merkle_proof(LEAVES_LEN: number, leaves_hashed: number, element_hash: number, proof: number)` → `number`
  - `_get_merkle_root_from_proof(PROOF_LEN: number, element_hash: number, proof: number, root: number)` → `number`
  - `_verify_merkle_proof(PROOF_LEN: number, element_hash: number, root: number, proof: number)` → `number`
  - `_argon2(MNEMONIC_LEN: number, seed: number, mnemonic: number, salt: number)` → `number`
  - `_sha512_init(state: number)` → `number`
  - `_sha512_update(state: number, in_data: number, in_len: number)` → `number`
  - `_sha512_final(state: number, out: number)` → `number`
  - `_cpace_ristretto255_from_hash(out: number, hash: number)` → `void`
  - `_cpace_ristretto255_scalarmult(out: number, scalar: number, point: number)` → `number`
  - `_cpace_ristretto255_scalar_random(out: number)` → `void`
  - `_x25519_keypair(pk: number, sk: number)` → `number`
  - `_x25519_dh(shared: number, sk: number, pk: number)` → `number`
  - `_hkdf_sha512_extract(prk: number, salt: number, salt_len: number, ikm: number, ikm_len: number)` → `number`
  - `_hkdf_sha512_expand(out: number, out_len: number, prk: number, info: number, info_len: number)` → `number`
  - `_encrypt_chachapoly_symmetric(out: number, data: number, data_len: number, key: number, nonce: number, aad: number, aad_len: number)` → `number`
  - `_decrypt_chachapoly_symmetric(out: number, ciphertext: number, ciphertext_len: number, key: number, nonce: number, aad: number, aad_len: number)` → `number`
  - `_carrier_aead_xchacha20poly1305_encrypt(out: number, data: number, data_len: number, key: number, nonce: number, aad: number, aad_len: number)` → `number`
  - `_carrier_aead_xchacha20poly1305_decrypt(out: number, ciphertext: number, ciphertext_len: number, key: number, nonce: number, aad: number, aad_len: number)` → `number`
  - `_receive_message_with_key(decrypted: number, message: number, merkle_root: number, message_key: number)` → `number`
  - `_mlkem512_keypair(pk: number, sk: number, coins64: number)` → `number`
  - `_mlkem512_encaps(ct: number, ss: number, pk: number, coins32: number)` → `number`
  - `_mlkem512_decaps(ss: number, ct: number, sk: number)` → `number`
  - `_hqc5_keypair(pk: number, sk: number, seed32: number)` → `number`
  - `_hqc5_encaps(ct: number, ss: number, pk: number, coins48: number)` → `number`
  - `_hqc5_decaps(ss: number, ct: number, sk: number)` → `number`
  - `_mlkem768_keypair(pk: number, sk: number, coins64: number)` → `number`
  - `_mlkem768_encaps(ct: number, ss: number, pk: number, coins32: number)` → `number`
  - `_mlkem768_decaps(ss: number, ct: number, sk: number)` → `number`
  - `_mlkem1024_keypair(pk: number, sk: number, coins64: number)` → `number`
  - `_mlkem1024_encaps(ct: number, ss: number, pk: number, coins32: number)` → `number`
  - `_mlkem1024_decaps(ss: number, ct: number, sk: number)` → `number`
  - `_fips202_shake256(out: number, out_len: number, input: number, input_len: number)` → `number`
  - `_fips202_sha3_256(out: number, input: number, input_len: number)` → `number`
- [`MlKem768X25519KeyPair`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/hybridKem.ts#L50)
- [`MlKemBackend`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L255)
  Async-compatible ML-KEM API. The WASM calls are synchronous, but promises allow a worker-backed implementation without changing protocol state machines.
  - `generateKeyPair()` → `Promise<MlKemKeyPair>`
  - `encapsulate(publicKey: Uint8Array<ArrayBufferLike>)` → `Promise<MlKemEncapsulation>`
  - `decapsulate(ciphertext: Uint8Array<ArrayBufferLike>, secretKey: Uint8Array<ArrayBufferLike>)` → `Promise<MlKemDecapsulation>`
- [`MlKemDecapsulation`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L242)
  - `destroy()` → `void`
- [`MlKemEncapsulation`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L232)
  - `destroy()` → `void`
- [`MlKemKeyPair`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L219)
  - `destroy()` → `void`
- [`MlKemParameterSet`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L8)
- [`MlKemSuiteDescriptor`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mlkem.ts#L38)
  Complete runtime description of one FIPS 203 parameter set.
- [`MnemonicValidation`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/mnemonic.ts#L38)
  The result of a mnemonic check, shaped for a form field: `reason` is a displayable sentence naming the first problem found, and is absent when the phrase is usable.
- [`OwnedEd25519KeyMaterial`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/ownedEd25519KeyMaterial.ts#L21)
- [`SignKeyPair`](https://github.com/p2party/p2party-js/blob/crypto-v0.1.3/packages/crypto/src/interfaces.ts#L58)
