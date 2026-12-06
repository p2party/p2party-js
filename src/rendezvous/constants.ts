import { MESSAGE_LEN } from "../protocol/wire";

// Bounds of the blind rendezvous client: its data channel, its store client
// and its carrier runtime.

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

// ── Sender waits (handleSendMessage.ts, reconcile.ts) ───────────────────────
// Every wait below is woken by the event it waits for. Its timer is the
// fallback for a wake-up that never comes, not a polling cadence.
//
// A sender held at MAX_BUFFERED_AMOUNT resumes once its data channel's buffer
// drains to this (`bufferedAmountLowThreshold`): one wake-up refills about
// eight 64 KiB frames instead of one.
export const SEND_BUFFER_LOW_THRESHOLD = MAX_BUFFERED_AMOUNT / 2;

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
// Bytes of an admission token: the allocation body's `privacyPassToken`, and
// the `authorization: Bearer <hex>` value on append and witness.
export const PROTOTYPE_STORE_ADMISSION_TOKEN_BYTES = 32;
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
