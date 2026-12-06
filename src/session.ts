import { messageKemWorkerBytes } from "./cryptography/messageKemWorkerBytes";
export {
  loadDirectory,
  pick,
  pickForRoom,
  roomInstanceScore,
  readServerDescriptor,
  relayAddresses,
  type DirectoryRoles,
  type ServerDescriptor,
} from "./directory";
import libcrypto from "./cryptography/libcrypto";
import {
  openConfirmedMessageChannel,
  type ConfirmedMessagePolicy,
  type ConfirmedMessageChannel,
} from "./cryptography/confirmedMessageChannel";
export {
  createConfirmedFileSender,
  openConfirmedFileReceiver,
  CONFIRMED_FILE_WRITE_OVERHEAD,
  type ConfirmedFileSender,
  type ConfirmedFileReceiver,
} from "./cryptography/confirmedMessageChannel";
export type {
  AuthenticatedRoomControl,
  RoomControlKind,
  ConfirmedMessagePolicy,
  ConfirmedMessageChannel,
  ConfirmedMessageSuite,
} from "./cryptography/confirmedMessageChannel";
import {
  concatBytes,
  hkdfSha512Expand,
  hkdfSha512Extract,
} from "./cryptography/webCryptoSha512";
export {
  solveAdmissionWork,
  type AdmissionChallenge,
} from "./utils/admissionWork";
export {
  createSeatRelayIssuer,
  HOSTED_RELAY_LIFETIME_MS,
  readRelayGrant,
  relayElapsedMs,
  RelayRefusal,
  retryRelayReturn,
  type RelayIssuer,
} from "./utils/relayIssuer";
export {
  createSignalingRelayIssuer,
  handleRelayReply,
  type RelayReply,
  type RelaySignaling,
} from "./utils/signalingRelayIssuer";
export type { TurnCredentials } from "./utils/interfaces";
export {
  canonicalIp,
  observeIceConnection,
  selectedIcePair,
  throughRelay,
  type IceObservation,
} from "./utils/iceObservation";
import { wasmLoader } from "./cryptography/wasmLoader";
import {
  openGroupEnvelopes,
  type GroupEnvelopes,
  type GroupEnvelopeScope,
} from "./groupEnvelopes";
import { roomFileCodec } from "./sessionRoomFiles";
export { MAX_ROOM_FILE_WRITE, type RoomFileProgress } from "./sessionRoomFiles";
import { secureRandomUint32 } from "./cryptography/random";
import { newKeyPair } from "./cryptography/ed25519";
import {
  newX25519KeyPair,
  x25519PublicFromSecret,
} from "./cryptography/x25519";
import {
  crossSignIdentityX25519,
  verifyIdentityCrossSig,
} from "./cryptography/identityCrossSig";
import {
  adoptRatchet,
  cloneRatchet,
  deserializeRatchet,
  ratchetEncrypt,
  serializeRatchet,
  wipeRatchet,
} from "./cryptography/ratchet";
import { getMerkleProof, getMerkleRoot } from "./cryptography/merkle";
import {
  crypto_hash_sha512_BYTES,
  crypto_sign_ed25519_BYTES,
  crypto_sign_ed25519_PUBLICKEYBYTES,
  crypto_sign_ed25519_SECRETKEYBYTES,
  crypto_scalarmult_curve25519_BYTES,
  crypto_scalarmult_curve25519_SCALARBYTES,
} from "./cryptography/interfaces";
import {
  buildChannelInput,
  performHandshakeCore,
  type HandshakeTransport,
} from "./handlers/handshakeCore";
import {
  createMessageChunkSealer,
  decryptMessageChunk,
  messageCacheKey,
  type MessageChunkSealer,
} from "./handlers/messageChunkCrypto";
import { parseChunkFrameHeader } from "./handlers/chunkFrame";
import {
  MAX_ACTIVE_RECEIVE_KEYS,
  SparsePqHealingState,
} from "./handlers/pqHealingRuntime";
import { hashMerkleLeafWasm } from "./utils/leafHash";
import { hexToUint8Array } from "./utils/uint8array";
import {
  CHUNK_LEN,
  DECRYPTED_LEN,
  DOOR_PROTOCOL_VERSION,
  MAX_SKIP_SESSION,
  METADATA_LEN,
  PROOF_LEN,
  PROTOCOL_VERSION,
  RATCHET_ROOT_SUITE_MLKEM512,
  RATCHET_ROOT_SUITE_MLKEM768,
  RATCHET_ROOT_SUITE_MLKEM1024,
  WIRE_CHUNK_FRAME_LEN,
} from "./utils/constants";
import { rootSuiteToRoomPqMode } from "./roomPolicy";
import { deserializeMetadata, serializeMetadata } from "./utils/metadata";
import { MessageType } from "./utils/messageTypes";
import { AsyncMutex } from "./utils/mutex";

import type { LibCrypto } from "./cryptography/libcrypto";
import type {
  RatchetHeader,
  RatchetSessionSecrets,
  RatchetState,
} from "./cryptography/ratchet";
import type { RoomPqMode } from "./roomPolicy";
import type { RatchetRootSuite } from "./utils/constants";

// Format version 4 is the protocol-v4 break: the snapshot carries the sparse
// PQ machine/root/epoch/turn/counters plus its active combined receive keys
// (inside the appended P2EDGE4 checkpoint) alongside the Double Ratchet. A v3
// snapshot is rejected outright. Suite tags are unchanged provenance codes.
//
// Format 5 inserts the record of superseded receiving chains (before the PQ
// checkpoint) that decrypt() uses to reject replays, and its checkpoint holds
// no active receive keys: decrypt() wipes a message's key once it returns.
// Format 4, written by 0.14.10, is still read. Every active receive key in it
// belongs to a message that version already returned, so restore turns those
// keys into replay-record entries and wipes them.
const SESSION_SNAPSHOT_VERSION = 5;
const SESSION_SNAPSHOT_VERSION_0_14 = 4;
const SESSION_ROOT_SUITE_3DH_ML_KEM_768_CPACE21 = 3;
const SESSION_ROOT_SUITE_3DH_ML_KEM_512_CPACE21 = 4;
const SESSION_ROOT_SUITE_3DH_ML_KEM_1024_CPACE21 = 5;
const SESSION_MAGIC = new Uint8Array([
  0x50, 0x32, 0x50, 0x53, 0x45, 0x53, 0x53, 0x00,
]); // "P2PSESS\0"
const SNAPSHOT_FLAG_SENDING_CHAIN = 1 << 0;
const SNAPSHOT_FLAG_RECEIVING_CHAIN = 1 << 1;
const SNAPSHOT_FLAG_REMOTE_DH = 1 << 2;
// The v4 snapshot always carries an edge PQ checkpoint and records the stable
// role so restore rebuilds the runtime with the correct control-frame
// direction.
const SNAPSHOT_FLAG_INITIATOR = 1 << 3;
const SNAPSHOT_KNOWN_FLAGS =
  SNAPSHOT_FLAG_SENDING_CHAIN |
  SNAPSHOT_FLAG_RECEIVING_CHAIN |
  SNAPSHOT_FLAG_REMOTE_DH |
  SNAPSHOT_FLAG_INITIATOR;
const SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES = 4;
const SNAPSHOT_MAX_PQ_CHECKPOINT_BYTES = 256 * 1024;
const SNAPSHOT_FIXED_PREFIX_LEN =
  SESSION_MAGIC.length +
  4 + // snapshot version, protocol version, flags, root suite
  3 * 8 + // Ns, Nr, PN
  32 + // root key
  32 + // self DH public key
  32 + // self DH secret key
  2; // skipped-key count
const SNAPSHOT_SKIPPED_ENTRY_LEN = 32 + 8 + 32;
const SNAPSHOT_PREVIOUS_CHAIN_COUNT_BYTES = 2;
const SNAPSHOT_PREVIOUS_CHAIN_ENTRY_LEN = 32 + 8; // remote DH public key, length
// The replay record keeps one entry per superseded receiving chain: the peer's
// DH public key and how many messages the chain held, no key material. The cap
// equals the active receive-key cap, so the consumed-message identities of any
// format-4 snapshot (at most that many keys) convert without dropping a chain.
const MAX_PREVIOUS_RECEIVE_CHAINS = MAX_ACTIVE_RECEIVE_KEYS;
const SESSION_WASM_PAGES = 32;
const SESSION_METADATA_NAME = "p2party-session";

import type { SessionContactAuthentication } from "./contactIdentity";
import { captureContactAuth } from "./cryptography/contactSignature";
export type {
  IdentitySigningSuite,
  ContactCredential,
  ContactPqSuite,
  ContactSigningKey,
  ContactSignatureProvider,
  SessionContactAuthentication,
} from "./contactIdentity";
export {
  setAllowedIdentitySigningSuites,
  contactSuites,
  signingIdentityId,
  readSigningIdentityId,
  contactProofBytes,
  isContactPqSuite,
  isContactProofHex,
  isSigningProofHex,
} from "./contactIdentity";
export {
  generateContactSigningKey,
  restoreContactSigningKey,
  signContactDigest,
  verifyContactDigest,
} from "./cryptography/contactSignature";
export type { HandshakeTransport };
export { MAX_SESSION_HANDSHAKE_FRAME_BYTES } from "./handlers/handshakeFrame";
export type { RoomPqMode } from "./roomPolicy";

/**
 * The wire constants a caller needs to build its own outer framing. The
 * session hands back opaque fixed-size frames and expects the same back, so an
 * adapter has to length-check and version-check records itself; re-exporting
 * these keeps it from hardcoding values that a wire break would silently
 * invalidate.
 */
export { DOOR_PROTOCOL_VERSION, PROTOCOL_VERSION, WIRE_CHUNK_FRAME_LEN };
/** The plaintext one uniform cell carries: an `encrypt` of at most this
 * many bytes returns exactly one frame. */
export const SESSION_CELL_PLAINTEXT_BYTES = CHUNK_LEN;

/**
 * `decrypt()` rejects with this when the session cannot open the message
 * again: it already returned it (a replay or a duplicate delivery), or the
 * bounded skip window evicted the message's skipped key before it arrived. The
 * check covers the current receiving chain and the most recent superseded
 * ones. Nothing is committed and the session stays usable.
 *
 * It does not prove the application received the message: in the eviction
 * case it never did. Do not acknowledge or stop retransmitting on it alone.
 *
 * `name` is always "SessionReplayError". Check it rather than `instanceof`
 * when the session may come from another bundle: the `p2party` and
 * `p2party/session` entry points each bundle their own copy of this class.
 */
export class SessionReplayError extends Error {
  override readonly name = "SessionReplayError";

  constructor() {
    super(
      "session: message cannot be opened again (already decrypted or its key expired)",
    );
  }
}

export interface LocalSessionIdentity {
  ed25519PublicKey: Uint8Array;
  x25519PublicKey: Uint8Array;
  /** The X25519 identity secret used by interactive 3DH; never Ed25519. */
  x25519SecretKey: Uint8Array;
  x25519CrossSignature: Uint8Array;
}

export type SessionAgreementKey = Pick<
  LocalSessionIdentity,
  "x25519PublicKey" | "x25519SecretKey"
>;
export interface GeneratedSessionIdentity extends LocalSessionIdentity {
  ed25519SecretKey: Uint8Array;
}

export interface SessionChannelBinding {
  channelId: Uint8Array;
  localFingerprint: Uint8Array;
  remoteFingerprint: Uint8Array;
}

export interface SessionCryptoOptions {
  /**
   * Local/self-hosted libcrypto.wasm bytes; an override, rarely a necessity.
   * Omitted, the loader reads this release's WASM from the installed package on
   * Node and Bun and checks it against the build-pinned SHA-512, so an offline
   * install already works; it falls back to the versioned p2party CDN under the
   * same SRI when that read fails, which is also the only path in a browser.
   */
  wasmBinary?: ArrayBuffer | Uint8Array;
}

export type SessionAuth =
  { mode: "nopin"; pin?: never } | { mode: "pin"; pin: Uint8Array };

export type CreateSessionOptions = {
  transport: HandshakeTransport;
  role: "initiator" | "responder";
  identity: LocalSessionIdentity | SessionAgreementKey;
  /** Externally pinned (or explicitly TOFU-accepted) peer Ed25519 identity. */
  peerIdentityEd25519PublicKey?: Uint8Array;
  /** Require both selected post-quantum identities to sign this live hybrid session. */
  contactAuthentication?: SessionContactAuthentication;
  channel: SessionChannelBinding;
  /** Exact suite chosen out-of-band for both peers; defaults to ML-KEM-768. */
  pqMode?: RoomPqMode;
  crypto?: SessionCryptoOptions;
} & SessionAuth;

export interface EncryptedSessionMessage {
  protocolVersion: 4;
  /** The message Merkle root; authenticated as AEAD additional data. */
  root: Uint8Array;
  /** Uniform protocol-v4 chunk frames. */
  frames: Uint8Array[];
}

/**
 * One exact sealed sparse-PQ control cell to dispatch after the caller has
 * persisted the mutated session, plus whether a durable write is required
 * before sending (false for an exact duplicate response).
 */
export interface SessionControlOutput {
  readonly frame: Uint8Array | null;
  readonly requiresPersistBeforeSend: boolean;
}

export interface P2PartySession {
  readonly protocolVersion: 4;
  readonly pqMode: RoomPqMode;
  /** True for either role after a successful handshake; false after destroy. */
  readonly canEncrypt: boolean;
  /** Current authenticated PQ epoch; 0 before any healing exchange. */
  readonly pqEpoch: bigint;
  /** True while a sparse-PQ healing exchange blocks application traffic. */
  readonly healingInProgress: boolean;
  /** Bind this live pair to one certified room policy. Applications route the
   * returned opaque frames over any available transport. */
  createConfirmedMessageChannel(
    policy: ConfirmedMessagePolicy,
  ): Promise<ConfirmedMessageChannel>;
  encrypt(plaintext: Uint8Array): Promise<EncryptedSessionMessage>;
  decrypt(message: EncryptedSessionMessage): Promise<Uint8Array>;
  /**
   * A 64-byte secret exported from this live pair's handshake:
   * HKDF-SHA-512-Expand(pair exporter, "p2party/session/export/v1\0" ‖
   * label, 64). Both ends derive the same value for the same label; nobody
   * else can. Use it to authenticate small records beside the uniform cells,
   * as the room's hop control frames do. Available on a freshly created
   * session until a confirmed message channel consumes the exporter; a
   * restored session has none.
   */
  exportSecret(label: string): Promise<Uint8Array>;
  /**
   * Store-free sparse-PQ healing for custom transports. Contract: after any of
   * these returns a frame, the caller MUST persist `serialize()` BEFORE
   * sending that frame, so a crash cannot fork the OFFER/ADVANCE/ACK sequence.
   *
   * `prepareHealing` starts a due local exchange (returns null when not due or
   * not this side's turn). `acceptControlFrame` processes an inbound OFFER,
   * ADVANCE, or ACK and returns the exact response to send. `pendingControl`
   * returns the exact frame to retransmit for a dropped flight.
   */
  prepareHealing(): Promise<SessionControlOutput>;
  acceptControlFrame(frame: Uint8Array): Promise<SessionControlOutput>;
  pendingControl(): Promise<Uint8Array | null>;
  /**
   * Plaintext secret snapshot (Double Ratchet + PQ machine/root/epoch/turn/
   * counters + the replay record of superseded receiving chains). Store only
   * under authenticated encryption with rollback protection; never send this
   * blob to the peer.
   */
  serialize(): Promise<Uint8Array>;
  destroy(): Promise<void>;
}

export interface GenerateSessionIdentityOptions extends SessionCryptoOptions {
  ed25519KeyPair?: {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
  };
}

const copyBytes = (value: Uint8Array): Uint8Array => Uint8Array.from(value);

const exactArrayBuffer = (value: ArrayBuffer | Uint8Array): ArrayBuffer => {
  if (value instanceof Uint8Array) return value.slice().buffer;
  return value.slice(0);
};

function requireBytes(
  value: unknown,
  name: string,
  expectedLength?: number,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array))
    throw new TypeError(`${name} must be a Uint8Array`);
  if (expectedLength !== undefined && value.length !== expectedLength)
    throw new RangeError(`${name} must be ${String(expectedLength)} bytes`);
}

const requireSafeUint = (value: number, name: string): void => {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > Number.MAX_SAFE_INTEGER
  )
    throw new RangeError(`${name} must be a non-negative safe integer`);
};

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
};

const bytesHex = (value: Uint8Array): string =>
  Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");

const sha512 = async (value: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-512", value.slice().buffer),
  );

const loadSessionCrypto = async (
  options?: SessionCryptoOptions,
): Promise<LibCrypto> => {
  const wasmMemory = new WebAssembly.Memory({
    initial: SESSION_WASM_PAGES,
    maximum: SESSION_WASM_PAGES,
  });
  if (options?.wasmBinary) {
    const bytes = exactArrayBuffer(options.wasmBinary);
    const module = (await libcrypto({
      wasmBinary: bytes,
      wasmMemory,
      getRandomValue: secureRandomUint32,
    })) as LibCrypto;
    messageKemWorkerBytes.set(module, bytes);
    return module;
  }
  return (await wasmLoader(wasmMemory)) as LibCrypto;
};

/** Use room file cells on an application-supplied authenticated ordered carrier. */
export const createRoomFileCodec = async (options?: SessionCryptoOptions) =>
  roomFileCodec(await loadSessionCrypto(options));

const validateAgreement = (identity: SessionAgreementKey): void => {
  if (!identity || typeof identity !== "object")
    throw new TypeError("identity is required");
  requireBytes(
    identity.x25519PublicKey,
    "identity.x25519PublicKey",
    crypto_scalarmult_curve25519_BYTES,
  );
  requireBytes(
    identity.x25519SecretKey,
    "identity.x25519SecretKey",
    crypto_scalarmult_curve25519_SCALARBYTES,
  );
};
const validateAgreementPair = (
  identity: SessionAgreementKey,
  module: LibCrypto,
) => {
  const derived = x25519PublicFromSecret(identity.x25519SecretKey, module);
  try {
    if (!bytesEqual(derived, identity.x25519PublicKey))
      throw new Error("identity X25519 public and secret keys do not match");
  } finally {
    derived.fill(0);
  }
};
export const generateSessionAgreementKey = async (
  options?: SessionCryptoOptions,
): Promise<SessionAgreementKey> => {
  const pair = await newX25519KeyPair(await loadSessionCrypto(options));
  return { x25519PublicKey: pair.publicKey, x25519SecretKey: pair.secretKey };
};

export const generateSessionIdentity = async (
  options: GenerateSessionIdentityOptions = {},
): Promise<GeneratedSessionIdentity> => {
  const module = await loadSessionCrypto(options);
  let edPublic: Uint8Array | null = null;
  let edSecret: Uint8Array | null = null;
  let xSecret: Uint8Array | null = null;
  try {
    if (options.ed25519KeyPair) {
      requireBytes(
        options.ed25519KeyPair.publicKey,
        "ed25519KeyPair.publicKey",
        crypto_sign_ed25519_PUBLICKEYBYTES,
      );
      requireBytes(
        options.ed25519KeyPair.secretKey,
        "ed25519KeyPair.secretKey",
        crypto_sign_ed25519_SECRETKEYBYTES,
      );
      edPublic = copyBytes(options.ed25519KeyPair.publicKey);
      edSecret = copyBytes(options.ed25519KeyPair.secretKey);
    } else {
      const generated = await newKeyPair(module);
      edPublic = generated.publicKey;
      edSecret = generated.secretKey;
    }

    const x25519 = await newX25519KeyPair(module);
    xSecret = x25519.secretKey;
    const x25519CrossSignature = await crossSignIdentityX25519(
      x25519.publicKey,
      edSecret,
      module,
    );
    if (
      !(await verifyIdentityCrossSig(
        x25519.publicKey,
        x25519CrossSignature,
        edPublic,
        module,
      ))
    )
      throw new Error("ed25519KeyPair public and secret keys do not match");
    const result: GeneratedSessionIdentity = {
      ed25519PublicKey: edPublic,
      ed25519SecretKey: edSecret,
      x25519PublicKey: x25519.publicKey,
      x25519SecretKey: xSecret,
      x25519CrossSignature,
    };
    edPublic = null;
    edSecret = null;
    xSecret = null;
    return result;
  } finally {
    edPublic?.fill(0);
    edSecret?.fill(0);
    xSecret?.fill(0);
  }
};

interface PreparedMessage {
  root: Uint8Array;
  chunks: Uint8Array[];
  plaintexts: Uint8Array[];
}

const wipePreparedMessage = (prepared: PreparedMessage): void => {
  for (const chunk of prepared.chunks) chunk.fill(0);
  for (const plaintext of prepared.plaintexts) plaintext.fill(0);
};

const prepareMessage = async (
  plaintext: Uint8Array,
  module: LibCrypto,
): Promise<PreparedMessage> => {
  const totalSize = plaintext.length;
  const totalChunks = Math.max(1, Math.ceil(totalSize / CHUNK_LEN));
  const chunks: Uint8Array[] = [];
  const plaintexts: Uint8Array[] = [];
  try {
    for (let index = 0; index < totalChunks; index++) {
      const start = index * CHUNK_LEN;
      const usefulLength = Math.min(CHUNK_LEN, Math.max(0, totalSize - start));
      const chunk = globalThis.crypto.getRandomValues(
        new Uint8Array(CHUNK_LEN),
      );
      chunk.set(plaintext.subarray(start, start + usefulLength), 0);
      chunks.push(chunk);
    }

    const contentHash = await sha512(plaintext);
    const leaves = new Uint8Array(totalChunks * crypto_hash_sha512_BYTES);
    for (let index = 0; index < chunks.length; index++) {
      leaves.set(
        hashMerkleLeafWasm(chunks[index], module),
        index * crypto_hash_sha512_BYTES,
      );
    }
    // getMerkleRoot returns the input view for a one-leaf tree, so always take
    // an owned copy before wiping the temporary leaf array below.
    const root = Uint8Array.from(await getMerkleRoot(leaves, module));

    for (let index = 0; index < chunks.length; index++) {
      const proof = await getMerkleProof(
        leaves,
        hashMerkleLeafWasm(chunks[index], module),
        module,
        PROOF_LEN,
      );
      const usefulLength = Math.min(
        CHUNK_LEN,
        Math.max(0, totalSize - index * CHUNK_LEN),
      );
      const metadata = serializeMetadata({
        schemaVersion: 1,
        messageType: MessageType.Unknown,
        hash: contentHash,
        totalSize,
        date: new Date(0),
        name: SESSION_METADATA_NAME,
        chunkStartIndex: 0,
        chunkEndIndex: usefulLength,
        chunkIndex: index,
      });
      const chunkPlaintext = new Uint8Array(DECRYPTED_LEN);
      chunkPlaintext.set(metadata, 0);
      chunkPlaintext.set(proof, METADATA_LEN);
      chunkPlaintext.set(chunks[index], METADATA_LEN + PROOF_LEN);
      plaintexts.push(chunkPlaintext);
    }
    contentHash.fill(0);
    leaves.fill(0);
    return { root, chunks, plaintexts };
  } catch (error) {
    for (const chunk of chunks) chunk.fill(0);
    for (const value of plaintexts) value.fill(0);
    throw error;
  }
};

interface DecryptedRecord {
  metadata: ReturnType<typeof deserializeMetadata>;
  chunk: Uint8Array;
}

const validateAndJoinRecords = async (
  records: DecryptedRecord[],
): Promise<Uint8Array> => {
  if (records.length === 0)
    throw new Error("session: encrypted message has no frames");

  const first = records[0].metadata;
  requireSafeUint(first.totalSize, "metadata.totalSize");
  const expectedChunks = Math.max(1, Math.ceil(first.totalSize / CHUNK_LEN));
  if (records.length !== expectedChunks)
    throw new Error("session: incomplete or excessive frame set");
  const byIndex = new Map<number, DecryptedRecord>();

  for (const record of records) {
    const metadata = record.metadata;
    requireSafeUint(metadata.chunkIndex, "metadata.chunkIndex");
    requireSafeUint(metadata.chunkStartIndex, "metadata.chunkStartIndex");
    requireSafeUint(metadata.chunkEndIndex, "metadata.chunkEndIndex");
    requireSafeUint(metadata.totalSize, "metadata.totalSize");
    if (
      metadata.schemaVersion !== 1 ||
      metadata.messageType !== MessageType.Unknown ||
      metadata.name !== SESSION_METADATA_NAME ||
      metadata.date.getTime() !== 0
    )
      throw new Error("session: unsupported encrypted metadata");
    if (
      metadata.totalSize !== first.totalSize ||
      !bytesEqual(metadata.hash, first.hash)
    )
      throw new Error("session: inconsistent encrypted metadata");
    if (metadata.chunkIndex >= expectedChunks || metadata.chunkStartIndex !== 0)
      throw new Error("session: invalid encrypted chunk range");
    const expectedLength = Math.min(
      CHUNK_LEN,
      Math.max(0, first.totalSize - metadata.chunkIndex * CHUNK_LEN),
    );
    if (metadata.chunkEndIndex !== expectedLength)
      throw new Error("session: invalid encrypted chunk length");
    if (byIndex.has(metadata.chunkIndex))
      throw new Error("session: duplicate encrypted chunk");
    byIndex.set(metadata.chunkIndex, record);
  }

  const plaintext = new Uint8Array(first.totalSize);
  for (let index = 0; index < expectedChunks; index++) {
    const record = byIndex.get(index);
    if (!record) throw new Error("session: missing encrypted chunk");
    const usefulLength = record.metadata.chunkEndIndex;
    plaintext.set(record.chunk.subarray(0, usefulLength), index * CHUNK_LEN);
  }

  const contentHash = await sha512(plaintext);
  const validHash = bytesEqual(contentHash, first.hash);
  contentHash.fill(0);
  if (!validHash) {
    plaintext.fill(0);
    throw new Error("session: plaintext hash mismatch");
  }
  return plaintext;
};

const sameRatchetHeader = (
  left: ReturnType<typeof parseChunkFrameHeader>["header"],
  right: ReturnType<typeof parseChunkFrameHeader>["header"],
): boolean =>
  left.N === right.N &&
  left.PN === right.PN &&
  bytesEqual(left.dhPub, right.dhPub);

class Session implements P2PartySession {
  readonly protocolVersion = PROTOCOL_VERSION;
  readonly #module: LibCrypto;
  readonly #mutex = new AsyncMutex();
  readonly #amInitiator: boolean;
  /**
   * Superseded receiving chains, oldest first: remote DH public key (hex) to
   * the number of messages that chain held. With the ratchet's own receive
   * counter and skipped-key map this identifies every message the session
   * already returned on those chains, without keeping any message key.
   */
  readonly #previousReceiveChains: Map<string, number>;
  #state: RatchetState;
  #pq: SparsePqHealingState;
  #destroyed = false;
  #exporter: Uint8Array | null;
  #confirmed: ConfirmedMessageChannel | null = null;

  constructor(
    state: RatchetState,
    module: LibCrypto,
    pq: SparsePqHealingState,
    amInitiator: boolean,
    previousReceiveChains: Map<string, number>,
    exporter: Uint8Array | null = null,
  ) {
    this.#exporter = exporter;
    this.#state = state;
    this.#module = module;
    this.#pq = pq;
    this.#amInitiator = amInitiator;
    this.#previousReceiveChains = previousReceiveChains;
  }

  get pqMode(): RoomPqMode {
    return rootSuiteToRoomPqMode(this.#state.rootSuite);
  }

  get canEncrypt(): boolean {
    return (
      !this.#destroyed &&
      !this.#confirmed &&
      this.#state.sendingChainKey !== null &&
      !this.#pq.trafficBlocked
    );
  }

  get pqEpoch(): bigint {
    this.#assertLive();
    return this.#pq.epoch;
  }

  get healingInProgress(): boolean {
    return !this.#destroyed && this.#pq.trafficBlocked;
  }

  #assertLive(): void {
    if (this.#destroyed) throw new Error("session: session is destroyed");
  }

  async createConfirmedMessageChannel(policy: ConfirmedMessagePolicy) {
    const owned: ConfirmedMessagePolicy = {
      ...policy,
      roomAnchor: Uint8Array.from(policy.roomAnchor),
      policyDigest: Uint8Array.from(policy.policyDigest),
      localMember: Uint8Array.from(policy.localMember),
      remoteMember: Uint8Array.from(policy.remoteMember),
    };
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      if (this.pqMode !== "hybrid-mlkem1024")
        throw new Error(
          "this policy requires a fresh ML-KEM-1024 pair handshake",
        );
      if (!this.#exporter || this.#confirmed)
        throw new Error(
          "a fresh authenticated pair session is required for this room policy",
        );
      const channel = await openConfirmedMessageChannel(
        this.#module,
        this.#exporter,
        this.#amInitiator,
        owned,
      );
      this.#exporter.fill(0);
      this.#exporter = null;
      this.#confirmed = channel;
      return channel;
    });
  }

  async exportSecret(label: string): Promise<Uint8Array> {
    if (typeof label !== "string" || !label || label.length > 256)
      throw new TypeError("label must be a short nonempty string");
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      if (!this.#exporter)
        throw new Error("this session has no exporter to derive from");
      return hkdfSha512Expand(
        this.#exporter,
        new TextEncoder().encode("p2party/session/export/v1\0" + label),
        64,
      );
    });
  }

  async encrypt(plaintext: Uint8Array): Promise<EncryptedSessionMessage> {
    requireBytes(plaintext, "plaintext");
    const ownedPlaintext = copyBytes(plaintext);
    return this.#mutex.runExclusive(async () => {
      let prepared: PreparedMessage | null = null;
      let next: RatchetState | null = null;
      let messageKey: Uint8Array | null = null;
      let sealer: MessageChunkSealer | null = null;
      let committed = false;
      try {
        this.#assertLive();
        if (this.#confirmed)
          throw new Error(
            "use the confirmed room message channel; reconnect after a restart",
          );
        if (this.#pq.trafficBlocked)
          throw new Error("session: sparse-PQ healing is in progress");
        if (!this.#state.sendingChainKey)
          throw new Error("ratchet: no sending chain");
        prepared = await prepareMessage(ownedPlaintext, this.#module);
        next = cloneRatchet(this.#state);
        const encrypted = ratchetEncrypt(next, this.#module);
        messageKey = encrypted.messageKey;
        // Always combine against the current PQ epoch (zero before healing,
        // then each successive epoch after ACK).
        const pqContext = this.#pq.currentMessageContext();
        // The combined key is derived once and seals every chunk.
        const chunkSealer = createMessageChunkSealer(
          messageKey,
          encrypted.header,
          pqContext,
          this.#module,
        );
        sealer = chunkSealer;
        const root = prepared.root;
        const frames = prepared.plaintexts.map((chunk) =>
          chunkSealer.seal(chunk, root),
        );
        adoptRatchet(this.#state, next);
        this.#pq.noteApplicationMessage();
        committed = true;
        return {
          protocolVersion: PROTOCOL_VERSION,
          root: copyBytes(prepared.root),
          frames,
        };
      } finally {
        ownedPlaintext.fill(0);
        sealer?.wipe();
        messageKey?.fill(0);
        if (next && !committed) wipeRatchet(next);
        if (prepared) wipePreparedMessage(prepared);
      }
    });
  }

  async decrypt(message: EncryptedSessionMessage): Promise<Uint8Array> {
    if (!message || typeof message !== "object")
      throw new TypeError("message is required");
    if (message.protocolVersion !== PROTOCOL_VERSION)
      throw new Error("session: unsupported protocol version");
    requireBytes(message.root, "message.root", crypto_hash_sha512_BYTES);
    if (!Array.isArray(message.frames) || message.frames.length === 0)
      throw new Error("session: encrypted message has no frames");
    for (const frame of message.frames) {
      requireBytes(frame, "message frame");
      if (frame.length !== WIRE_CHUNK_FRAME_LEN)
        throw new Error("session: invalid encrypted frame length");
    }

    const root = copyBytes(message.root);
    const frames = message.frames.map(copyBytes);
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      if (this.#confirmed)
        throw new Error(
          "use the confirmed room message channel; reconnect after a restart",
        );
      const parsed = frames.map((frame) => parseChunkFrameHeader(frame));
      for (let index = 1; index < parsed.length; index++) {
        if (!sameRatchetHeader(parsed[0].header, parsed[index].header))
          throw new Error("session: mixed ratchet headers");
      }
      const nonces = new Set<string>();
      for (const frame of parsed) {
        const nonce = bytesHex(frame.nonce);
        if (nonces.has(nonce))
          throw new Error("session: duplicate chunk nonce");
        nonces.add(nonce);
      }
      const header = parsed[0].header;
      if (this.#alreadyDecrypted(header)) {
        root.fill(0);
        throw new SessionReplayError();
      }

      // If this message opens a new receiving chain, the current one becomes
      // superseded. The ratchet first derives skipped keys up to the header's
      // PN, so the superseded chain ends at max(Nr, PN) when it was open.
      const supersededRemote = this.#state.dhRemotePub
        ? copyBytes(this.#state.dhRemotePub)
        : null;
      const supersededLength = this.#state.receivingChainKey
        ? Math.max(this.#state.Nr, header.PN)
        : this.#state.Nr;

      const next = cloneRatchet(this.#state);
      // Each call carries one whole logical message, so its combined key is
      // needed only inside this call: it is staged here and wiped on every
      // exit. The ratchet has already consumed it, and the replay record
      // remembers that, so a later delivery cannot open the message again.
      const stagedCache = new Map<string, Uint8Array>();
      const decryptedBuffers: Uint8Array[] = [];
      let committed = false;
      try {
        const records: DecryptedRecord[] = [];
        for (const frame of frames) {
          const result = decryptMessageChunk(
            next,
            frame,
            stagedCache,
            root,
            this.#module,
            (epoch: bigint) => this.#pq.resolveMessageContext(epoch),
          );
          if (!result.ok || !result.decrypted)
            throw new Error("session: encrypted frame authentication failed");
          decryptedBuffers.push(result.decrypted);
          const metadata = deserializeMetadata(
            result.decrypted.subarray(0, METADATA_LEN),
          );
          records.push({
            metadata,
            chunk: result.decrypted.subarray(METADATA_LEN + PROOF_LEN),
          });
        }

        const plaintext = await validateAndJoinRecords(records);
        const nextRemote = next.dhRemotePub;
        if (
          supersededRemote &&
          nextRemote &&
          !bytesEqual(supersededRemote, nextRemote)
        ) {
          // A peer that returns to an earlier DH key makes that chain current
          // again; the record never holds the current chain.
          this.#previousReceiveChains.delete(bytesHex(nextRemote));
          if (supersededLength > 0)
            rememberReceiveChain(
              this.#previousReceiveChains,
              bytesHex(supersededRemote),
              supersededLength,
            );
        }
        adoptRatchet(this.#state, next);
        // A single logical session message is one DR step.
        this.#pq.noteApplicationMessage();
        committed = true;
        return plaintext;
      } finally {
        root.fill(0);
        for (const decrypted of decryptedBuffers) decrypted.fill(0);
        for (const value of stagedCache.values()) value.fill(0);
        if (!committed) wipeRatchet(next);
      }
    });
  }

  /**
   * True when the ratchet can no longer derive this header's message key
   * because it was already used: below the receive counter on the current
   * chain, or below the recorded length of a superseded chain, and in both
   * cases not held in the skipped-key map.
   */
  #alreadyDecrypted(header: RatchetHeader): boolean {
    if (this.#state.skipped.has(messageCacheKey(header.dhPub, header.N)))
      return false;
    const remote = this.#state.dhRemotePub;
    if (remote && bytesEqual(header.dhPub, remote))
      return header.N < this.#state.Nr;
    const length = this.#previousReceiveChains.get(bytesHex(header.dhPub));
    return length !== undefined && header.N < length;
  }

  async prepareHealing(): Promise<SessionControlOutput> {
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      if (!this.#pq.healingDue()) return NO_CONTROL;
      const frame = await this.#pq.prepareHealingOffer();
      this.#pq.markPendingDispatched();
      return { frame, requiresPersistBeforeSend: true };
    });
  }

  async acceptControlFrame(frame: Uint8Array): Promise<SessionControlOutput> {
    requireBytes(frame, "control frame", WIRE_CHUNK_FRAME_LEN);
    const owned = copyBytes(frame);
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      const result = await this.#pq.acceptControlFrame(owned);
      if (result.changed && result.dispatch && this.#pq.pendingRetryAt !== null)
        this.#pq.markPendingDispatched();
      return {
        frame: result.dispatch,
        requiresPersistBeforeSend: result.changed,
      };
    });
  }

  async pendingControl(): Promise<Uint8Array | null> {
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      return this.#pq.copyPendingFrame();
    });
  }

  async serialize(): Promise<Uint8Array> {
    return this.#mutex.runExclusive(async () => {
      this.#assertLive();
      if (this.#confirmed)
        throw new Error(
          "use the confirmed room message channel; reconnect after a restart",
        );
      return encodeSessionSnapshot(
        this.#state,
        this.#pq,
        this.#amInitiator,
        this.#previousReceiveChains,
      );
    });
  }

  async destroy(): Promise<void> {
    await this.#mutex.runExclusive(async () => {
      if (this.#destroyed) return;
      this.#exporter?.fill(0);
      this.#exporter = null;
      await this.#confirmed?.destroy();
      wipeRatchet(this.#state);
      this.#pq.destroy();
      this.#previousReceiveChains.clear();
      this.#destroyed = true;
    });
  }
}

/**
 * Record a superseded receiving chain, keeping the most recent
 * MAX_PREVIOUS_RECEIVE_CHAINS (oldest evicted first). An older chain that
 * falls out is still never decrypted again: its message keys are gone, so a
 * replay from it fails authentication instead of raising SessionReplayError.
 */
const rememberReceiveChain = (
  record: Map<string, number>,
  dhPubHex: string,
  length: number,
): void => {
  record.set(dhPubHex, Math.max(record.get(dhPubHex) ?? 0, length));
  for (const oldest of record.keys()) {
    if (record.size <= MAX_PREVIOUS_RECEIVE_CHAINS) break;
    record.delete(oldest);
  }
};

/**
 * Every active receive key in a restored checkpoint belongs to a message the
 * session already returned: format 4 kept each one and never evicted it,
 * format 5 writes none. Record each key's (dhPub, N) identity, so the message
 * stays rejected, then wipe the key. Keys of the current receiving chain need
 * no entry: the ratchet's receive counter already covers them. A converted
 * chain's length also covers its still-skipped keys, which stay decryptable
 * until used; for a format-5 entry that adjustment changes nothing.
 */
const retireRestoredReceiveKeys = (
  keys: Map<string, Uint8Array>,
  state: RatchetState,
  record: Map<string, number>,
): void => {
  const currentRemote = state.dhRemotePub ? bytesHex(state.dhRemotePub) : null;
  // Both maps use canonical "dhPubHex:N[:epoch]" identities.
  const lengthOf = (identity: string): [string, number] => {
    const [dhPubHex, n] = identity.split(":");
    return [dhPubHex, Number(n) + 1];
  };
  for (const [cacheKey, messageKey] of keys) {
    messageKey.fill(0);
    const [dhPubHex, length] = lengthOf(cacheKey);
    if (dhPubHex !== currentRemote && Number.isSafeInteger(length))
      rememberReceiveChain(record, dhPubHex, length);
  }
  keys.clear();
  for (const skippedKey of state.skipped.keys()) {
    const [dhPubHex, length] = lengthOf(skippedKey);
    const recorded = record.get(dhPubHex);
    if (recorded !== undefined && Number.isSafeInteger(length))
      record.set(dhPubHex, Math.max(recorded, length));
  }
};

const NO_CONTROL: SessionControlOutput = {
  frame: null,
  requiresPersistBeforeSend: false,
};

const validateSnapshotState = (state: RatchetState): void => {
  requireBytes(state.rootKey, "snapshot.rootKey", 32);
  requireBytes(state.dhSelfPub, "snapshot.dhSelfPub", 32);
  requireBytes(state.dhSelfSec, "snapshot.dhSelfSec", 32);
  if (state.sendingChainKey)
    requireBytes(state.sendingChainKey, "snapshot.sendingChainKey", 32);
  if (state.receivingChainKey)
    requireBytes(state.receivingChainKey, "snapshot.receivingChainKey", 32);
  if (state.dhRemotePub)
    requireBytes(state.dhRemotePub, "snapshot.dhRemotePub", 32);
  requireSafeUint(state.Ns, "snapshot.Ns");
  requireSafeUint(state.Nr, "snapshot.Nr");
  requireSafeUint(state.PN, "snapshot.PN");
  if (
    (state.sendingChainKey ||
      state.receivingChainKey ||
      state.skipped.size > 0) &&
    !state.dhRemotePub
  )
    throw new Error("snapshot: chain state requires a remote DH key");
  if (state.skipped.size > MAX_SKIP_SESSION)
    throw new Error("snapshot: too many skipped message keys");
};

const writeU64 = (view: DataView, offset: number, value: number): number => {
  requireSafeUint(value, "snapshot counter");
  view.setBigUint64(offset, BigInt(value), false);
  return offset + 8;
};

const snapshotSuiteTag = (suite: RatchetRootSuite): number => {
  if (suite === RATCHET_ROOT_SUITE_MLKEM768)
    return SESSION_ROOT_SUITE_3DH_ML_KEM_768_CPACE21;
  if (suite === RATCHET_ROOT_SUITE_MLKEM512)
    return SESSION_ROOT_SUITE_3DH_ML_KEM_512_CPACE21;
  if (suite === RATCHET_ROOT_SUITE_MLKEM1024)
    return SESSION_ROOT_SUITE_3DH_ML_KEM_1024_CPACE21;
  throw new Error("snapshot: unsupported root suite");
};

const snapshotTagRootSuite = (tag: number): RatchetRootSuite => {
  if (tag === SESSION_ROOT_SUITE_3DH_ML_KEM_768_CPACE21)
    return RATCHET_ROOT_SUITE_MLKEM768;
  if (tag === SESSION_ROOT_SUITE_3DH_ML_KEM_512_CPACE21)
    return RATCHET_ROOT_SUITE_MLKEM512;
  if (tag === SESSION_ROOT_SUITE_3DH_ML_KEM_1024_CPACE21)
    return RATCHET_ROOT_SUITE_MLKEM1024;
  throw new Error("snapshot: unsupported root suite");
};

const encodeSessionSnapshot = (
  state: RatchetState,
  pq: SparsePqHealingState,
  amInitiator: boolean,
  previousReceiveChains: ReadonlyMap<string, number>,
): Uint8Array => {
  validateSnapshotState(state);
  if (previousReceiveChains.size > MAX_PREVIOUS_RECEIVE_CHAINS)
    throw new Error("snapshot: too many superseded receiving chains");
  const serialized = serializeRatchet(state);
  // The PQ checkpoint carries the machine/root/epoch/turn/counters, exact
  // outbox and replay/ACK caches. Its active receive-key set is empty for a
  // session: decrypt() never keeps a key past its own call.
  const pqCheckpoint = pq.serialize();
  if (
    pqCheckpoint.length === 0 ||
    pqCheckpoint.length > SNAPSHOT_MAX_PQ_CHECKPOINT_BYTES
  ) {
    pqCheckpoint.fill(0);
    throw new Error("snapshot: PQ checkpoint length is invalid");
  }
  try {
    const flags =
      (serialized.sendingChainKey ? SNAPSHOT_FLAG_SENDING_CHAIN : 0) |
      (serialized.receivingChainKey ? SNAPSHOT_FLAG_RECEIVING_CHAIN : 0) |
      (serialized.dhRemotePub ? SNAPSHOT_FLAG_REMOTE_DH : 0) |
      (amInitiator ? SNAPSHOT_FLAG_INITIATOR : 0);
    const optionalKeyCount =
      Number(Boolean(serialized.sendingChainKey)) +
      Number(Boolean(serialized.receivingChainKey)) +
      Number(Boolean(serialized.dhRemotePub));
    const output = new Uint8Array(
      SNAPSHOT_FIXED_PREFIX_LEN +
        optionalKeyCount * 32 +
        serialized.skippedMessageKeys.length * SNAPSHOT_SKIPPED_ENTRY_LEN +
        SNAPSHOT_PREVIOUS_CHAIN_COUNT_BYTES +
        previousReceiveChains.size * SNAPSHOT_PREVIOUS_CHAIN_ENTRY_LEN +
        SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES +
        pqCheckpoint.length,
    );
    const view = new DataView(output.buffer);
    let offset = 0;
    output.set(SESSION_MAGIC, offset);
    offset += SESSION_MAGIC.length;
    output[offset++] = SESSION_SNAPSHOT_VERSION;
    output[offset++] = PROTOCOL_VERSION;
    output[offset++] = flags;
    output[offset++] = snapshotSuiteTag(serialized.rootSuite);
    offset = writeU64(view, offset, serialized.Ns);
    offset = writeU64(view, offset, serialized.Nr);
    offset = writeU64(view, offset, serialized.PN);
    output.set(new Uint8Array(serialized.rootKey), offset);
    offset += 32;
    if (serialized.sendingChainKey) {
      output.set(new Uint8Array(serialized.sendingChainKey), offset);
      offset += 32;
    }
    if (serialized.receivingChainKey) {
      output.set(new Uint8Array(serialized.receivingChainKey), offset);
      offset += 32;
    }
    output.set(new Uint8Array(serialized.dhSelfPub), offset);
    offset += 32;
    output.set(new Uint8Array(serialized.dhSelfSec), offset);
    offset += 32;
    if (serialized.dhRemotePub) {
      output.set(new Uint8Array(serialized.dhRemotePub), offset);
      offset += 32;
    }
    view.setUint16(offset, serialized.skippedMessageKeys.length, false);
    offset += 2;
    for (const skipped of serialized.skippedMessageKeys) {
      requireBytes(new Uint8Array(skipped.dhPub), "snapshot.skipped.dhPub", 32);
      requireBytes(
        new Uint8Array(skipped.messageKey),
        "snapshot.skipped.messageKey",
        32,
      );
      output.set(new Uint8Array(skipped.dhPub), offset);
      offset += 32;
      offset = writeU64(view, offset, skipped.n);
      output.set(new Uint8Array(skipped.messageKey), offset);
      offset += 32;
    }
    view.setUint16(offset, previousReceiveChains.size, false);
    offset += SNAPSHOT_PREVIOUS_CHAIN_COUNT_BYTES;
    for (const [dhPubHex, length] of previousReceiveChains) {
      const dhPub = hexToUint8Array(dhPubHex);
      requireBytes(dhPub, "snapshot.previousChain.dhPub", 32);
      if (length < 1) throw new Error("snapshot: empty superseded chain");
      output.set(dhPub, offset);
      offset += 32;
      offset = writeU64(view, offset, length);
    }
    view.setUint32(offset, pqCheckpoint.length, false);
    offset += SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES;
    output.set(pqCheckpoint, offset);
    offset += pqCheckpoint.length;
    return output;
  } finally {
    pqCheckpoint.fill(0);
    new Uint8Array(serialized.rootKey).fill(0);
    if (serialized.sendingChainKey)
      new Uint8Array(serialized.sendingChainKey).fill(0);
    if (serialized.receivingChainKey)
      new Uint8Array(serialized.receivingChainKey).fill(0);
    new Uint8Array(serialized.dhSelfSec).fill(0);
    for (const skipped of serialized.skippedMessageKeys)
      new Uint8Array(skipped.messageKey).fill(0);
  }
};

interface DecodedSessionSnapshot {
  readonly state: RatchetState;
  readonly pqCheckpoint: Uint8Array;
  readonly amInitiator: boolean;
  /** Empty for a format-4 snapshot. */
  readonly previousReceiveChains: Map<string, number>;
}

const decodeSessionSnapshot = (
  snapshot: Uint8Array,
): DecodedSessionSnapshot => {
  requireBytes(snapshot, "snapshot");
  const bytes = copyBytes(snapshot);
  let offset = 0;
  let ownershipTransferred = false;
  const ownedSecretCopies: Uint8Array[] = [];
  const take = (length: number): Uint8Array => {
    if (
      !Number.isSafeInteger(length) ||
      length < 0 ||
      offset + length > bytes.length
    )
      throw new Error("snapshot: truncated input");
    // A view avoids the old take().slice() temporary. The aggregate `bytes`
    // buffer is wiped in finally; fields that must outlive parsing get exactly
    // one owned copy below.
    const value = bytes.subarray(offset, offset + length);
    offset += length;
    return value;
  };
  const takeBuffer = (length: number, secret = false): ArrayBuffer => {
    const buffer = take(length).slice().buffer;
    if (secret) ownedSecretCopies.push(new Uint8Array(buffer));
    return buffer;
  };
  const readU64 = (): number => {
    if (offset + 8 > bytes.length)
      throw new Error("snapshot: truncated counter");
    const value = new DataView(
      bytes.buffer,
      bytes.byteOffset + offset,
      8,
    ).getBigUint64(0, false);
    offset += 8;
    if (value > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error("snapshot: counter exceeds safe-integer range");
    return Number(value);
  };

  try {
    if (!bytesEqual(take(SESSION_MAGIC.length), SESSION_MAGIC))
      throw new Error("snapshot: invalid magic");
    const version = take(1)[0];
    if (
      version !== SESSION_SNAPSHOT_VERSION &&
      version !== SESSION_SNAPSHOT_VERSION_0_14
    )
      throw new Error("snapshot: unsupported snapshot version");
    if (take(1)[0] !== PROTOCOL_VERSION)
      throw new Error("snapshot: unsupported protocol version");
    const flags = take(1)[0];
    if ((flags & ~SNAPSHOT_KNOWN_FLAGS) !== 0)
      throw new Error("snapshot: unknown flags");
    const rootSuite = snapshotTagRootSuite(take(1)[0]);

    const Ns = readU64();
    const Nr = readU64();
    const PN = readU64();
    const rootKey = takeBuffer(32, true);
    const sendingChainKey =
      flags & SNAPSHOT_FLAG_SENDING_CHAIN ? takeBuffer(32, true) : null;
    const receivingChainKey =
      flags & SNAPSHOT_FLAG_RECEIVING_CHAIN ? takeBuffer(32, true) : null;
    const dhSelfPub = takeBuffer(32);
    const dhSelfSec = takeBuffer(32, true);
    const dhRemotePub = flags & SNAPSHOT_FLAG_REMOTE_DH ? takeBuffer(32) : null;
    if ((sendingChainKey || receivingChainKey) && dhRemotePub === null)
      throw new Error("snapshot: chain state requires a remote DH key");
    if (offset + 2 > bytes.length)
      throw new Error("snapshot: missing skipped-key count");
    const skippedCount = new DataView(
      bytes.buffer,
      bytes.byteOffset + offset,
      2,
    ).getUint16(0, false);
    offset += 2;
    if (skippedCount > MAX_SKIP_SESSION)
      throw new Error("snapshot: too many skipped message keys");
    if (dhRemotePub === null && skippedCount > 0)
      throw new Error("snapshot: skipped keys require a remote DH key");
    const skippedRemaining = skippedCount * SNAPSHOT_SKIPPED_ENTRY_LEN;
    if (
      bytes.length - offset <
      skippedRemaining + SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES
    )
      throw new Error("snapshot: truncated input");

    const skippedMessageKeys: RatchetSessionSecrets["skippedMessageKeys"] = [];
    const seen = new Set<string>();
    for (let index = 0; index < skippedCount; index++) {
      const dhPubBytes = take(32);
      const n = readU64();
      const messageKeyBytes = take(32);
      const key = `${bytesHex(dhPubBytes)}:${String(n)}`;
      if (seen.has(key))
        throw new Error("snapshot: duplicate skipped message key");
      seen.add(key);
      skippedMessageKeys.push({
        dhPub: dhPubBytes.slice().buffer,
        n,
        messageKey: (() => {
          const buffer = messageKeyBytes.slice().buffer;
          ownedSecretCopies.push(new Uint8Array(buffer));
          return buffer;
        })(),
      });
    }

    const previousReceiveChains = new Map<string, number>();
    if (version === SESSION_SNAPSHOT_VERSION) {
      if (offset + SNAPSHOT_PREVIOUS_CHAIN_COUNT_BYTES > bytes.length)
        throw new Error("snapshot: missing superseded-chain count");
      const chainCount = new DataView(
        bytes.buffer,
        bytes.byteOffset + offset,
        SNAPSHOT_PREVIOUS_CHAIN_COUNT_BYTES,
      ).getUint16(0, false);
      offset += SNAPSHOT_PREVIOUS_CHAIN_COUNT_BYTES;
      if (chainCount > MAX_PREVIOUS_RECEIVE_CHAINS)
        throw new Error("snapshot: too many superseded receiving chains");
      if (chainCount > 0 && dhRemotePub === null)
        throw new Error("snapshot: superseded chains require a remote DH key");
      const currentRemote = dhRemotePub
        ? bytesHex(new Uint8Array(dhRemotePub))
        : null;
      for (let index = 0; index < chainCount; index++) {
        const dhPubHex = bytesHex(take(32));
        const length = readU64();
        if (length < 1) throw new Error("snapshot: empty superseded chain");
        if (dhPubHex === currentRemote || previousReceiveChains.has(dhPubHex))
          throw new Error("snapshot: duplicate receiving chain");
        previousReceiveChains.set(dhPubHex, length);
      }
    }
    if (offset + SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES > bytes.length)
      throw new Error("snapshot: truncated input");

    const pqCheckpointLength = new DataView(
      bytes.buffer,
      bytes.byteOffset + offset,
      SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES,
    ).getUint32(0, false);
    offset += SNAPSHOT_PQ_CHECKPOINT_LENGTH_BYTES;
    if (
      pqCheckpointLength === 0 ||
      pqCheckpointLength > SNAPSHOT_MAX_PQ_CHECKPOINT_BYTES
    )
      throw new Error("snapshot: PQ checkpoint length is invalid");
    if (bytes.length - offset !== pqCheckpointLength)
      throw new Error("snapshot: truncated input or trailing bytes");
    const pqCheckpoint = take(pqCheckpointLength).slice();
    ownedSecretCopies.push(pqCheckpoint);

    const state = deserializeRatchet({
      rootSuite,
      rootKey,
      sendingChainKey,
      receivingChainKey,
      dhSelfPub,
      dhSelfSec,
      dhRemotePub,
      Ns,
      Nr,
      PN,
      skippedMessageKeys,
    });
    ownershipTransferred = true;
    return {
      state,
      pqCheckpoint,
      amInitiator: (flags & SNAPSHOT_FLAG_INITIATOR) !== 0,
      previousReceiveChains,
    };
  } finally {
    bytes.fill(0);
    if (!ownershipTransferred)
      for (const secret of ownedSecretCopies) secret.fill(0);
  }
};

export const createSession = async (
  options: CreateSessionOptions,
): Promise<P2PartySession> => {
  if (!options || typeof options !== "object")
    throw new TypeError("session options are required");
  if (options.role !== "initiator" && options.role !== "responder")
    throw new Error("role must be initiator or responder");
  if (
    !options.transport ||
    typeof options.transport.send !== "function" ||
    typeof options.transport.recv !== "function"
  )
    throw new TypeError("transport must provide send() and recv()");
  validateAgreement(options.identity);
  const localEd =
    "ed25519PublicKey" in options.identity ? options.identity : undefined;
  if (!options.contactAuthentication?.local) {
    requireBytes(
      localEd?.ed25519PublicKey,
      "identity.ed25519PublicKey",
      crypto_sign_ed25519_PUBLICKEYBYTES,
    );
    requireBytes(
      localEd?.x25519CrossSignature,
      "identity.x25519CrossSignature",
      crypto_sign_ed25519_BYTES,
    );
  }
  if (!options.contactAuthentication?.peer)
    requireBytes(
      options.peerIdentityEd25519PublicKey,
      "peerIdentityEd25519PublicKey",
      crypto_sign_ed25519_PUBLICKEYBYTES,
    );
  if (!options.channel || typeof options.channel !== "object")
    throw new TypeError("channel binding is required");
  requireBytes(options.channel.channelId, "channel.channelId");
  if (options.channel.channelId.length === 0)
    throw new RangeError("channel.channelId must not be empty");
  requireBytes(
    options.channel.localFingerprint,
    "channel.localFingerprint",
    32,
  );
  requireBytes(
    options.channel.remoteFingerprint,
    "channel.remoteFingerprint",
    32,
  );
  const runtimeAuth = options as {
    mode?: unknown;
    pin?: unknown;
    pqMode?: unknown;
  };
  if (runtimeAuth.mode !== "pin" && runtimeAuth.mode !== "nopin")
    throw new Error("mode must be pin or nopin");
  const mode = runtimeAuth.mode;
  const pqMode = runtimeAuth.pqMode ?? "hybrid-mlkem768";
  if (
    pqMode !== "hybrid-mlkem512" &&
    pqMode !== "hybrid-mlkem768" &&
    pqMode !== "hybrid-mlkem1024"
  )
    throw new Error(
      "pqMode must select ML-KEM-512, ML-KEM-768, or ML-KEM-1024",
    );
  let pin: Uint8Array | null = null;
  if (mode === "pin") {
    requireBytes(runtimeAuth.pin, "pin");
    if (runtimeAuth.pin.length === 0)
      throw new RangeError("pin must not be empty");
    pin = copyBytes(runtimeAuth.pin);
  } else if (runtimeAuth.pin !== undefined) {
    throw new Error("pin must not be provided in nopin mode");
  }

  const role = options.role;
  const transport = options.transport;
  const auth =
    options.contactAuthentication === undefined
      ? undefined
      : captureContactAuth(options.contactAuthentication);
  const identitySecret = copyBytes(options.identity.x25519SecretKey);
  const identityPublic = auth?.local
    ? hexToUint8Array(auth.local.fingerprint)
    : copyBytes(localEd!.ed25519PublicKey);
  const identityX25519Public = copyBytes(options.identity.x25519PublicKey);
  const identityCrossSignature = auth?.local
    ? new Uint8Array(64)
    : copyBytes(localEd!.x25519CrossSignature);
  const peerIdentityPublic = auth?.peer
    ? hexToUint8Array(auth.peer.fingerprint)
    : copyBytes(options.peerIdentityEd25519PublicKey!);
  const channelId = copyBytes(options.channel.channelId);
  const localFingerprint = copyBytes(options.channel.localFingerprint);
  const remoteFingerprint = copyBytes(options.channel.remoteFingerprint);
  let rootSecret: Uint8Array | null = null;
  let pqHealingRoot: Uint8Array | null = null;
  let pqHealingBinding: Uint8Array | null = null;
  let state: RatchetState | null = null;
  let pq: SparsePqHealingState | null = null;
  try {
    const module = await loadSessionCrypto(options.crypto);
    validateAgreementPair(
      {
        x25519PublicKey: identityX25519Public,
        x25519SecretKey: identitySecret,
      },
      module,
    );
    if (
      !auth?.local &&
      !(await verifyIdentityCrossSig(
        identityX25519Public,
        identityCrossSignature,
        identityPublic,
        module,
      ))
    )
      throw new Error("identity X25519 cross-signature is invalid");
    const initiator = role === "initiator";
    const channelInput = buildChannelInput({
      channelId,
      ikInitiator: initiator ? identityPublic : peerIdentityPublic,
      ikResponder: initiator ? peerIdentityPublic : identityPublic,
      fpInitiator: initiator ? localFingerprint : remoteFingerprint,
      fpResponder: initiator ? remoteFingerprint : localFingerprint,
      pqMode,
    });
    const result = await performHandshakeCore(
      transport,
      {
        mode,
        pqMode,
        pin,
        channelInput,
        amInitiator: initiator,
        idSelfSec: identitySecret,
        selfIdentityX25519Pub: identityX25519Public,
        selfIdentityCrossSignature: identityCrossSignature,
        peerIdentityEd25519Pub: peerIdentityPublic,
        contactAuthentication: auth,
      },
      module,
    );
    state = result.state;
    rootSecret = result.secret;
    pqHealingRoot = result.pqHealing.rootKey;
    pqHealingBinding = result.pqHealing.binding;
    // Consume the PQ bootstrap into the session-owned runtime; the constructor
    // copies the root/binding, so the loose buffers are wiped in finally.
    pq = new SparsePqHealingState({
      module,
      pqMode,
      rootSuite: state.rootSuite,
      binding: pqHealingBinding,
      rootKey: pqHealingRoot,
      nextOfferer: result.pqHealing.nextOfferer,
      amInitiator: initiator,
    });
    const exporter = await hkdfSha512Extract(
      concatBytes(
        new TextEncoder().encode("p2party/confirmed-message/v1/pair-exporter"),
        pqHealingBinding,
      ),
      rootSecret,
    );
    const session = new Session(
      state,
      module,
      pq,
      initiator,
      new Map(),
      exporter,
    );
    state = null;
    pq = null;
    return session;
  } finally {
    identitySecret.fill(0);
    auth?.local?.seed.fill(0);
    pin?.fill(0);
    rootSecret?.fill(0);
    pqHealingRoot?.fill(0);
    pqHealingBinding?.fill(0);
    if (state) wipeRatchet(state);
    pq?.destroy();
  }
};

export const restoreSession = async (
  snapshot: Uint8Array,
  crypto?: SessionCryptoOptions,
): Promise<P2PartySession> => {
  const decoded = decodeSessionSnapshot(snapshot);
  let pq: SparsePqHealingState | null = null;
  try {
    const module = await loadSessionCrypto(crypto);
    // Rebuild the PQ runtime from the appended checkpoint. The whole snapshot
    // is the caller's authenticated-at-rest unit, so the expected binding is
    // read from the checkpoint itself; restore still validates that the
    // internal binding, suite, and direction are self-consistent.
    const expectedBinding = SparsePqHealingState.readCheckpointBinding(
      decoded.pqCheckpoint,
    );
    try {
      pq = SparsePqHealingState.restore(decoded.pqCheckpoint, {
        module,
        pqMode: rootSuiteToRoomPqMode(decoded.state.rootSuite),
        rootSuite: decoded.state.rootSuite,
        binding: expectedBinding,
        amInitiator: decoded.amInitiator,
      });
    } finally {
      expectedBinding.fill(0);
    }
    retireRestoredReceiveKeys(
      pq.activeReceiveKeys,
      decoded.state,
      decoded.previousReceiveChains,
    );
    const session = new Session(
      decoded.state,
      module,
      pq,
      decoded.amInitiator,
      decoded.previousReceiveChains,
    );
    pq = null;
    return session;
  } catch (error) {
    wipeRatchet(decoded.state);
    pq?.destroy();
    throw error;
  } finally {
    decoded.pqCheckpoint.fill(0);
  }
};

// Store-free entry for deriving a named invitation inside a dedicated worker.
export {
  deriveNamedRoom,
  normalizeNamedRoomName,
  generateNamedRoomName,
  createNamedRoom,
  generateNamedRoomPin,
} from "./namedRoom";
export {
  ONE_ROOM_KEY_DOMAIN,
  createOneRoomDoor,
  deriveOneRoomDoor,
  oneRoomLocator,
  oneRoomLocatorCommitment,
  type OneRoomDoorKeys,
} from "./oneRoomKeys";
export { setWasmSourceUrl } from "./cryptography/wasmLoader";

/**
 * End-to-end envelopes for peer-hosted groups: a fresh X25519 + ML-KEM-1024 +
 * HQC-5 secret per message and recipient, under single-use prekeys each
 * member advertises in batches signed with its certified group identity.
 */
export const createGroupEnvelopes = async (
  scope: GroupEnvelopeScope,
  // `wasmBinary` makes it work offline: those bytes build the module and the
  // HQC worker, and no loader or network is used.
  options?: SessionCryptoOptions,
): Promise<GroupEnvelopes> =>
  openGroupEnvelopes(await loadSessionCrypto(options), scope);
export {
  GROUP_ENVELOPE_SUITE,
  GroupEnvelopeUnknownKey,
} from "./groupEnvelopes";
export type {
  GroupContentKey,
  GroupEnvelopes,
  GroupEnvelopeScope,
} from "./groupEnvelopes";

export { directIceConfiguration, hasRelayCandidate } from "./utils/directIce";
