// The SHA-512 digest and the ChaCha20-Poly1305 tag on the wire, in bytes.
// tests/protocol/wire.test.ts checks them against the cryptography module.
export const WIRE_HASH_LEN = 64;
export const WIRE_AEAD_TAG_LEN = 16;

export const MESSAGE_LEN = 64 * 1024;
// Protocol-wide application payload ceiling. This is enforced before outbound
// chunk planning and again after authenticated metadata is decrypted / inside
// the DB worker, before OPFS can pre-size a receive file.
export const MAX_MESSAGE_SIZE = 10 * 1024 * 1024 * 1024; // 10 GiB

export const NAME_LEN = 256;
export const METADATA_LEN =
  8 + // schemaVersion (8 bytes)
  1 + // messageType (1 byte)
  WIRE_HASH_LEN + // hash
  8 + // totalSize (8 bytes)
  8 + // date (8 bytes)
  NAME_LEN + // name (256 bytes)
  8 + // chunkStartIndex (8 bytes)
  8 + // chunkEndIndex (8 bytes)
  8; // chunkIndex (8 bytes)
export const PROOF_LEN =
  4 + // length of the proof
  48 * (WIRE_HASH_LEN + 1); // ceil(log2(tree)) <= 48 * (hash + position)
export const CHUNK_START =
  METADATA_LEN + // fixed
  PROOF_LEN; // Merkle proof max len of 3kb
// The v4 profile keeps the complete wire cell fixed at 65,490 bytes. Expanding
// the PQ epoch from one byte to a u64 adds seven clear-header bytes, so those
// bytes are paid for by padding: 65,405 bytes of authenticated plaintext after
// the 69-byte clear header and before the 16-byte AEAD tag.
export const CHUNK_PLAINTEXT_LEN = 65_405;
export const CHUNK_LEN = CHUNK_PLAINTEXT_LEN - CHUNK_START;
// Historical public send options require the configurable chunk payload to be
// larger than the non-payload budget. Keep that product bound explicitly named;
// it is not an on-wire box header.
export const CHUNK_SIZE_FLOOR = MESSAGE_LEN - CHUNK_LEN;
export const DECRYPTED_LEN = CHUNK_PLAINTEXT_LEN;

// ── protocol-v4 wire framing (SSOT; byte-matched in crypto's src/utils.h) ──────
// Clean v4 break: every data-channel frame begins with a 1-byte type tag so
// the inbound classifier is unambiguous (replaces the old length-only 64B /
// MESSAGE_LEN test). A mismatch here mis-routes frames silently, so the values
// are asserted equal to the C #defines by tests/wire.test.ts.
export const PROTOCOL_VERSION = 4;
/** The one signaling protocol p2party-server speaks and its descriptor
 * names: the door's (doorSignaling.ts of @p2party/rooms). */
export const DOOR_PROTOCOL_VERSION = 8;
export const RELAY_GRANT_PATH = "/service/relay-grant";
export const FRAME_TYPE_LEN = 1;
export const FRAME_TYPE_HANDSHAKE = 1;
export const FRAME_TYPE_CHUNK = 2;
export const FRAME_TYPE_RECEIPT = 3;
// Both cover and sparse-PQ control records use the same 65,490-byte cell
// geometry as application chunks. CANCEL is an encrypted cover-cell kind, not
// a separately observable outer frame type.
export const FRAME_TYPE_COVER = 4;
export const FRAME_TYPE_PQ_CONTROL = 5;
// Named-room per-message prekeys (byte-matched in utils.h). The FIRST cell of
// a named message has this outer type and carries its recipient-specific
// sealed KEM capsule in the last NAMED_PREKEY_START_BYTES of the cell. The
// capsule replaces zero padding of the staged plaintext, so the cell keeps the
// uniform 65,490-byte geometry and the common Merkle leaf. Later cells are
// ordinary FRAME_TYPE_CHUNK cells under the same key.
export const FRAME_TYPE_PREKEY_CHUNK = 8;
// ML-KEM-1024 ciphertext (1,568) ‖ HQC-5 v5.1.0 ciphertext (14,421), sealed
// with AES-256-GCM under the authenticated control direction: 12-byte nonce
// and 16-byte tag.
export const NAMED_PREKEY_START_BYTES = 1568 + 14421 + 12 + 16; // 16,017
// CPace/channel-input suite marker. 0x01 means the mandatory protocol-v4
// classical-or-CPace + ML-KEM-768 hybrid bootstrap. It is transcript/KDF
// context, not the KEM ciphertext and not a negotiation/fallback bit.
export const PQ_TAG_LEN = 1;
export const PQ_TAG = new Uint8Array([0x01]);

// ── protocol-v4 CHUNK frame header (SSOT; byte-matched in utils.h) ────────────
// A v4 message-chunk frame is:
//   FRAME_TYPE_CHUNK(1) ‖ dhPub(32) ‖ N(8 BE) ‖ PN(8 BE) ‖
//   pqEpoch(8 BE) ‖ nonce(12) ‖ ciphertext
// The ratchet header (dhPub, N, PN) is SHARED by every chunk of a message (one ratchet
// step per message); the 12-byte nonce is fresh + random per chunk. The epoch is
// an unsigned u64, represented as bigint in TypeScript, so it cannot silently
// lose precision. N/PN remain safe-integer JS numbers encoded as u64 BE.
export const RATCHET_DHPUB_LEN = 32;
export const RATCHET_N_LEN = 8;
export const RATCHET_PN_LEN = 8;
export const PQ_EPOCH_LEN = 8;
export const RATCHET_NONCE_LEN = 12;
// Complete clear header authenticated as application AAD, excluding the random
// nonce. The expected Merkle root is prepended by messageChunkCrypto.
export const CHUNK_AAD_HEADER_LEN =
  FRAME_TYPE_LEN +
  RATCHET_DHPUB_LEN +
  RATCHET_N_LEN +
  RATCHET_PN_LEN +
  PQ_EPOCH_LEN; // 57
// Where the ratchet header (dhPub ‖ N ‖ PN) ends in a chunk frame. Every chunk
// of one message carries the same bytes before this offset. Derived here for
// the TypeScript side; there is no matching C #define.
export const CHUNK_RATCHET_HEADER_END =
  FRAME_TYPE_LEN + RATCHET_DHPUB_LEN + RATCHET_N_LEN + RATCHET_PN_LEN; // 49
export const CHUNK_HEADER_LEN =
  RATCHET_DHPUB_LEN +
  RATCHET_N_LEN +
  RATCHET_PN_LEN +
  PQ_EPOCH_LEN +
  RATCHET_NONCE_LEN; // 68

// Complete v4 clear header, including nonce; ciphertext begins at byte 69.
export const MESSAGE_START = FRAME_TYPE_LEN + CHUNK_HEADER_LEN; // 69
// Full v4 chunk frame length remains exactly 65,490 bytes:
// 69-byte header ‖ 65,405-byte ciphertext ‖ 16-byte tag.
export const WIRE_CHUNK_FRAME_LEN =
  MESSAGE_START + DECRYPTED_LEN + WIRE_AEAD_TAG_LEN; // 65490

// Persisted/snapshot provenance for the authenticated, room-policy-selected
// protocol-v4 bootstrap suite. "3dh" is deliberate: this is interactive
// triple-DH, not Signal's asynchronous X3DH prekey protocol. PIN policy adds
// exact draft-21 CPace. The room policy fixes one suite before the handshake;
// there is no in-band negotiation, downgrade, or classical fallback.
export const RATCHET_ROOT_SUITE_MLKEM512 =
  "hybrid-3dh-mlkem512-cpace21-v4" as const;
export const RATCHET_ROOT_SUITE_MLKEM768 =
  "hybrid-3dh-mlkem768-cpace21-v4" as const;
export const RATCHET_ROOT_SUITE_MLKEM1024 =
  "hybrid-3dh-mlkem1024-cpace21-v4" as const;
export const RATCHET_ROOT_SUITES = [
  RATCHET_ROOT_SUITE_MLKEM512,
  RATCHET_ROOT_SUITE_MLKEM768,
  RATCHET_ROOT_SUITE_MLKEM1024,
] as const;
export type RatchetRootSuite = (typeof RATCHET_ROOT_SUITES)[number];

/** Backward source alias for the 0.10 default suite. */
export const RATCHET_ROOT_SUITE = RATCHET_ROOT_SUITE_MLKEM768;

export const isRatchetRootSuite = (value: unknown): value is RatchetRootSuite =>
  typeof value === "string" &&
  (RATCHET_ROOT_SUITES as readonly string[]).includes(value);
