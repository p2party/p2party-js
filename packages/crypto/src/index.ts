/**
 * @p2party/crypto: the cryptography the other p2party packages use, and
 * nothing above it. Native WebCrypto where the platform has it; the WASM
 * module (libsodium, mlkem-native and HQC, compiled with its provenance and
 * pinned by SHA-512) for the rest.
 */

export { VERSION } from "./version";

// The WASM module and its loader.
export { default as libcrypto, type LibCrypto } from "./libcrypto";
export { setWasmSourceUrl, wasmLoader } from "./wasmLoader";
export { messageKemWorkerBytes } from "./messageKemWorkerBytes";
export {
  crypto_aead_chacha20poly1305_ietf_ABYTES,
  crypto_aead_chacha20poly1305_ietf_KEYBYTES,
  crypto_aead_chacha20poly1305_ietf_NPUBBYTES,
  crypto_aead_xchacha20poly1305_ietf_ABYTES,
  crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
  crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
  crypto_hash_sha512_BYTES,
  crypto_scalarmult_curve25519_BYTES,
  crypto_scalarmult_curve25519_SCALARBYTES,
  crypto_sign_ed25519_BYTES,
  crypto_sign_ed25519_PUBLICKEYBYTES,
  crypto_sign_ed25519_SECRETKEYBYTES,
  type SignKeyPair,
} from "./interfaces";

// Hashes and key derivation.
export {
  hkdfSha512Expand,
  hkdfSha512Extract,
  hmacSha512,
  sha512,
} from "./webCryptoSha512";
export { hkdfExpand, hkdfExtract } from "./hkdf";
export { Sha512Stream } from "./sha512Stream";
export { hashFileStreaming } from "./hashStream";
export { getMerkleProof, getMerkleRoot } from "./merkle";
export { hashMerkleLeafWasm } from "./leafHash";

// Signatures, key agreement and PIN authentication.
export { keyPairFromSeed, newKeyPair, sign, verify } from "./ed25519";
export {
  captureConsistentEd25519KeyMaterial,
  wipeOwnedEd25519KeyMaterial,
  type OwnedEd25519KeyMaterial,
} from "./ownedEd25519KeyMaterial";
export {
  newX25519KeyPair,
  x25519Dh,
  x25519Keypair,
  x25519PublicFromSecret,
} from "./x25519";
export { cpaceFinish, cpaceStart, deriveGenerator } from "./cpace";

// Post-quantum key encapsulation.
export {
  createMlKemBackend,
  getMlKemSuite,
  type MlKemBackend,
  type MlKemDecapsulation,
  type MlKemEncapsulation,
  type MlKemKeyPair,
  type MlKemParameterSet,
  type MlKemSuiteDescriptor,
} from "./mlkem";
export { selectMessageMlKem } from "./nativeMessageMlKem";
export { acquireMessageHqc } from "./messageKemWorker";
export {
  createMlKem768X25519Backend,
  HybridKemInvalidCiphertextError,
  HybridKemInvalidPublicKeyError,
  validateMlKem768X25519PublicKey,
  type MlKem768X25519KeyPair,
} from "./hybridKem";
export { MLKEM768_X25519_SUITE } from "./hybridKemSuite";
export {
  deriveHpkeRecipientKeyPair,
  setupHpkePskRecipient,
  setupHpkePskSender,
} from "./hpke";
export {
  HPKE_HKDF_SHA512_KDF_ID,
  HPKE_MLKEM768_X25519_SUITE,
} from "./hpkeSuite";

// Authenticated encryption.
export { xchacha20poly1305Open, xchacha20poly1305Seal } from "./carrierAead";
export {
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
} from "./xchacha20poly1305";

// Recovery phrases and password hashing.
export {
  ENGLISH_WORDLIST,
  argon2,
  argon2Module,
  generateMnemonic,
  keyPairFromMnemonic,
  validateMnemonicPhrase,
  validateMnemonicWords,
  type MnemonicValidation,
} from "./mnemonic";

// Bytes, randomness and memory.
export { snapshotByteInput, type ByteInputConstraints } from "./byteInput";
export { bytesEqual, joinBytes } from "./uint8array";
export {
  ByteReader,
  ByteWriter,
  type ByteFailure,
  type ByteRefusal,
} from "./byteCodec";
export { fillRandomBytesInto, randomBytes, secureRandomUint32 } from "./random";
export { randomBytesToString, randomNumberInRange } from "./utils";
export { zeroFree } from "./zeroFree";
export { AsyncMutex } from "./mutex";
