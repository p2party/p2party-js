import {
  crypto_aead_chacha20poly1305_ietf_ABYTES,
  crypto_hash_sha512_BYTES,
} from "../cryptography/interfaces";

export const MESSAGE_LEN = 64 * 1024;
// Protocol-wide application payload ceiling. This is enforced before outbound
// chunk planning and again after authenticated metadata is decrypted / inside
// the DB worker, before OPFS can pre-size a receive file.
export const MAX_MESSAGE_SIZE = 10 * 1024 * 1024 * 1024; // 10 GiB
// High watermark for the data-channel send buffer (16 frames = 1 MiB). The old
// value of 2 frames meant ordinary congestion immediately spilled full 64KiB
// frames through the signaling server (which then sees sender/receiver, size,
// timing and the plaintext root label) — the exact metadata the chunking scheme
// tries to hide. Browsers buffer ~16 MiB, so 1 MiB keeps normal transfers on
// the peer-to-peer data channel and reserves server relay for a genuinely
// unavailable channel.
export const MAX_BUFFERED_AMOUNT = 16 * MESSAGE_LEN;

// ── Blind-rendezvous prototype data channel (prototype/webrtcProvider.ts) ────
// Inbound bounds, one pair per lane. A remote endpoint may speak before local
// certificate verification or session startup completes, and a reader may fall
// behind its peer, so what arrives with no reader waiting is queued, up to these
// bounds and no further. The control lane carries the protocol-v4 handshake
// alone: at most three frames from the peer, the largest 3,329 bytes (an
// ML-KEM-1024 HELLO). The app lane carries the message header and the uniform
// chunk frames; 16 MiB is 256 of them. The frame counts bound the per-frame
// overhead of tiny frames. The send side waits at MAX_BUFFERED_AMOUNT and
// resumes at SEND_BUFFER_LOW_THRESHOLD, as the main app's sender does.
export const PROTOTYPE_CONTROL_LANE_HIGH_WATER_BYTES = 64 * 1024;
export const PROTOTYPE_CONTROL_LANE_MAX_FRAMES = 16;
export const PROTOTYPE_APP_LANE_HIGH_WATER_BYTES = 16 * 1024 * 1024;
export const PROTOTYPE_APP_LANE_MAX_FRAMES = 1024;
// How long a graceful `stop()` of a prototype run waits for the data channel's
// send buffer to drain before it closes the channel anyway. The same 5 s as the
// default of `src/utils/drainAndClose.ts`.
export const PROTOTYPE_STOP_DRAIN_TIMEOUT_MS = 5_000;

export const NAME_LEN = 256;
export const METADATA_LEN =
  8 + // schemaVersion (8 bytes)
  1 + // messageType (1 byte)
  crypto_hash_sha512_BYTES + // hash
  8 + // totalSize (8 bytes)
  8 + // date (8 bytes)
  NAME_LEN + // name (256 bytes)
  8 + // chunkStartIndex (8 bytes)
  8 + // chunkEndIndex (8 bytes)
  8; // chunkIndex (8 bytes)
// Merkle internal-node domain byte: a node is SHA-512(0x01 ‖ left ‖ right),
// byte-matched with MERKLE_NODE_DOMAIN in src/cryptography/merkle.c. Leaves use
// 0x00 (src/utils/leafHash.ts).
export const MERKLE_NODE_DOMAIN = 0x01;
// Time target on a fine clock and work limit when clocks are coarsened.
// At the measured Chromium rate (~2.5 µs/hash), 256 hashes take ~0.64 ms.
export const PROOF_LEVEL_BUILD_SLICE_MS = 1;
export const PROOF_LEVEL_MAX_HASHES_PER_SLICE = 256;
export const PROOF_LEN =
  4 + // length of the proof
  48 * (crypto_hash_sha512_BYTES + 1); // ceil(log2(tree)) <= 48 * (hash + position)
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

// ── protocol-v4 wire framing (SSOT; byte-matched in cryptography/utils.h) ─────
// Clean v4 break: every data-channel frame begins with a 1-byte type tag so
// the inbound classifier is unambiguous (replaces the old length-only 64B /
// MESSAGE_LEN test). A mismatch here mis-routes frames silently, so the values
// are asserted equal to the C #defines by src/utils/constants.test.ts.
export const PROTOCOL_VERSION = 4;
/** The one signaling protocol p2party-server speaks and its descriptor
 * names: the door's (room/doorSignaling.ts). */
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
  MESSAGE_START + DECRYPTED_LEN + crypto_aead_chacha20poly1305_ietf_ABYTES; // 65490

// D2=B / SECURITY-1: domain separator for the Ed25519 cross-signature over the
// dedicated X25519 identity pub. The cross-sig signs
// (IDENTITY_CROSS_SIGN_DOMAIN_BYTES ‖ X25519_pub), NOT the bare pub, so it cannot
// collide with the login-challenge signing oracle (handleChallenge signs a raw
// 32-byte server-supplied nonce with the same Ed25519 identity key; a bare cross-sig
// would be forgeable by sending a chosen X25519 pub as that challenge). Same
// convention as the other p2party domain labels; TS-only (the cross-sig is
// produced/verified entirely in TS via ed25519 sign/verify — no C-side use).
export const IDENTITY_CROSS_SIGN_DOMAIN_BYTES = new TextEncoder().encode(
  "p2party-x25519-idsig-v1",
); // 23 bytes

// Exact group DSIs for the draft-21 CPACE-RISTR255-SHA512 cipher suite. These
// are standards constants, not p2party-local labels: changing either changes
// the PAKE and forfeits the draft's test vectors/security analysis.
export const CPACE_RISTRETTO255_DSI = "CPaceRistretto255";
export const CPACE_RISTRETTO255_ISK_DSI = "CPaceRistretto255_ISK";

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

// Double Ratchet KDF domain-separation labels (protocol-v4). These are the
// `info` strings for the two HKDF-SHA512 chains of the ratchet, and are SSOT
// constants that MUST byte-match any C-side kdf_rk/kdf_ck should one be added
// (the ratchet state machine currently derives them in TS on the compiled
// crypto_auth_hmacsha512 via hkdf.ts). Same "p2party-*-v1" convention as
// CPace DSIs above.
//   kdf_rk: (rootKey, DH(...)) -> (newRootKey ‖ chainKey)   [HKDF extract+expand]
//   kdf_ck: chainKey           -> (nextChainKey, messageKey) [two labelled HMACs]
export const KDF_RK_LABEL = "p2party-rk-v1";
export const KDF_CK_LABEL = "p2party-ck-v1";
export const KDF_MK_LABEL = "p2party-mk-v1";

// Anti-DoS bound on the Double Ratchet's out-of-order skipped-message-key map.
// A single DH-ratchet step (or a header with a large N) may derive at most
// MAX_SKIP message keys before the requested one; a jump beyond this MUST throw
// rather than loop unboundedly. The skipped-key map lives in JS (the WASM heap
// is fixed at 2 MB with growth off), so this bounds JS-side derivations, not the
// WASM heap. Measured conservatively against the 2 MB heap (~500).
export const MAX_SKIP = 512;

// Anti-DoS bound on the Double Ratchet's out-of-order skipped-message-key map,
// TOTAL across the whole session (not just one `ratchetDecrypt` call). MAX_SKIP
// above only bounds derivations within a single call; nothing stopped a peer
// from repeatedly forcing DH-steps (or gaps) across many calls to grow
// `state.skipped` — and thus RAM and the persisted IndexedDB row — without
// ceiling. 2000 is a few chains' worth of legitimate reordering headroom
// (MAX_SKIP=512 * ~4), bounded so an adversarial peer can't grow the map
// unboundedly; the oldest entries are evicted first when this is exceeded.
export const MAX_SKIP_SESSION = 2000;

// ── Sender waits (handleSendMessage.ts, reconcile.ts) ───────────────────────
// Every wait below is woken by the event it waits for. Its timer is the
// fallback for a wake-up that never comes, not a polling cadence.
//
// A sender held at MAX_BUFFERED_AMOUNT resumes once its data channel's buffer
// drains to this (`bufferedAmountLowThreshold`): one wake-up refills about
// eight 64 KiB frames instead of one.
export const SEND_BUFFER_LOW_THRESHOLD = MAX_BUFFERED_AMOUNT / 2;

// Resume-on-reconnect: a FULL peer reconnect (new RTCPeerConnection) destroys the
// per-message data channel — only "main" is auto-reopened — so an in-flight send
// must re-establish its own channel and continue. sendWithReconcile waits up to
// RECONNECT_RESUME_TIMEOUT_MS (polling every RECONNECT_RESUME_POLL_MS) for the
// peer's fresh connection to re-open the channel, and gives up after
// MAX_RESUME_ATTEMPTS reconnects so a flapping peer can't loop forever. The
// receiver re-emits its stored leaf-hash receipts on the new channel's onopen,
// so the sender rebuilds its acked-set and resends ONLY the still-missing reals.
// A "disconnected" edge is not abandoned immediately: handleConnectToPeer
// attempts an ICE restart and defers teardown by 8000 ms. Send admission waits
// longer than that, so a send issued during the repair is not failed while the
// peer is still in the roster and the UI still — correctly — shows it present.
export const PEER_ADMISSION_WAIT_MS = 12000;

// Streaming send-side hash: read the file from disk one HASH_WINDOW_BYTES slice
// at a time (O(1) memory — never the whole file) and feed it to the WASM
// incremental SHA-512 in HASH_WASM_CHUNK_BYTES sub-chunks (the WASM heap buffer
// is tiny and fixed; the merkle module's memory can't grow). SSOT.
export const HASH_WINDOW_BYTES = 1024 * 1024; // 1 MiB disk read window
export const HASH_WASM_CHUNK_BYTES = 64 * 1024; // 64 KiB WASM update buffer

// ── Blind-rendezvous prototype store, client and carrier runtime ────────────
// (prototype/store/*, prototype/storeClient.ts, prototype/carrierRuntime.ts)
//
// How far behind the clock a carrier runtime's schedule catches up, in windows.
// A page suspended for longer gives the older windows up whole and reports
// them missed, rather than coming back as a burst of every window it slept.
export const PROTOTYPE_MAX_READ_WINDOWS = 64;
// The furthest back, in windows, any request of an honest client lands at a
// store: a catch-up read reaches MAX_READ_WINDOWS + 1 back (reads lag the
// schedule by `publicReadLagWindows`), its answer may take up to one window
// (the client's request deadline), and a store clock ahead by under a window
// may already count one window more.
export const PROTOTYPE_READ_BACK_WINDOWS = PROTOTYPE_MAX_READ_WINDOWS + 3;
// A store's retention (inclusive, as `bucketIsReadable` defines it), stated in
// its signed descriptor. A store refuses to start below the minimum and a
// client refuses to use a store that states less, so no honest read ever
// meets an expired window. The default is about 17 minutes at the pinned
// 4,000 ms window and about 0.7 GB of idle rows per store.
export const PROTOTYPE_STORE_MIN_RETENTION_WINDOWS =
  PROTOTYPE_READ_BACK_WINDOWS;
export const PROTOTYPE_STORE_DEFAULT_RETENTION_WINDOWS = 256;
// One retention sweep deletes at most this many window rows, and as many
// witness windows; the entrypoint runs one per interval.
export const PROTOTYPE_STORE_SWEEP_BATCH_WINDOWS = 16;
export const PROTOTYPE_STORE_SWEEP_INTERVAL_MS = 1_000;
// Witness records one window holds from every caller together (the canonical
// cap of the records array), and new records one admission quota key may add.
export const PROTOTYPE_STORE_MAX_WITNESS_RECORDS_PER_WINDOW = 4_096;
export const PROTOTYPE_STORE_MAX_WITNESS_RECORDS_PER_QUOTA_KEY = 8;
// Units of work the store's mutation queue holds, queued and running. One
// window's honest work at the pinned profile is 8 allocations and 40 slot
// bindings; past the bound a request is answered 503 before it is queued.
export const PROTOTYPE_STORE_MAX_MUTATION_QUEUE_DEPTH = 64;
// Bytes of an admission token: the allocation body's `privacyPassToken`, and
// the `authorization: Bearer <hex>` value on append and witness.
export const PROTOTYPE_STORE_ADMISSION_TOKEN_BYTES = 32;
// `PRAGMA user_version` of the store's SQLite schema. 2 added the precomputed
// chunk and checkpoint response tables.
// Schema 3 journals newly bound open slots as binary rows until the next full snapshot.
export const PROTOTYPE_STORE_SQLITE_SCHEMA_VERSION = 3;
// A store client tracks at most this many appends awaiting their answer, and
// keeps slot hashes for this many scanned windows for receipts that arrive
// after the scan.
export const PROTOTYPE_STORE_CLIENT_MAX_IN_FLIGHT_APPENDS = 1_024;
export const PROTOTYPE_STORE_CLIENT_MAX_SCANNED_WINDOWS = 16;
// How long a store's descriptor is valid, from one minute before its chain
// start: 30 days. There is no rotation. Past the end the store refuses every
// request with one unsigned status (410) rather than answer under an expired
// descriptor, and a client stops using the store when its own clock reaches
// the end. The store states the limit in its start-up line.
export const PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS = 2_592_000_000n;
// The most retention a client lets a store's descriptor state, in windows:
// the pinned profile's `carrierRetentionWindows`, the most a store of it may
// keep (about 7.4 days at 4,000 ms). A descriptor stating more is refused at
// connect.
export const PROTOTYPE_STORE_MAX_RETENTION_WINDOWS = 160_000;
// Consecutive reports of one kind (a clock disagreement, a descriptor out of
// validity, a signed answer naming another descriptor or another request) on
// one route (reads, allocations, appends) of one store, with no believed
// answer on that route between them, after which a client stops using the
// store until it reconnects. An honest store within the allowed skew gives
// none of these except in the one window its validity begins or ends in
// (Task P3's measurement), and there the most it gives on one route is that
// window's appends (5 at the pinned profile) plus the requests in flight as
// validity ends; reads and allocations give at most two. 8 is above that.
export const PROTOTYPE_STORE_DISAGREEMENT_LIMIT = 8;
// A client that gets an unsigned 503 from a store sends that store nothing
// for a delay that doubles with each further 503, from the minimum (one
// finalizer tick of the stock server) to the maximum (eight windows at the
// pinned profile). Any other answer resets it.
export const PROTOTYPE_STORE_CLIENT_BACKOFF_MIN_MS = 250;
export const PROTOTYPE_STORE_CLIENT_BACKOFF_MAX_MS = 32_000;
