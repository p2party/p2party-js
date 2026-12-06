# Protocol-v4 browser verification harnesses

The signaling v5 rollout includes a dated record of the direct and TURN browser transfers, the Linux archive and the Wasm checksum. [SDK 0.15.0 acceptance results](release-0.15.0.md)

Real headless-Chromium E2E harnesses used to verify protocol v4 over **real
WebRTC** (real `RTCPeerConnection` + DTLS/SCTP DataChannels). Preserved here
as reproducible development fixtures. Keep `p2party-js`, `p2party-server`, and
`p2party.com` in sibling directories. The drivers resolve `playwright-core`
from `p2party.com/node_modules`; install the frontend dependencies with `npm ci`
and its Chromium browser with `npx playwright install chromium` before running
them. These are local, disposable test environments; use no production data or
credentials. Historical results below describe the exact versions originally
tested and do not certify later releases.

All runs use the **development** WASM (`src/cryptography/libcrypto.wasm`,
`ENVIRONMENT=web,worker,node`, SRI-pinned in `wasmLoader.ts`). Do NOT run
`npm run predist` before these — it overwrites that artifact with the
web-only production build that cannot instantiate under Bun.

## `webrtc-e2e/` — session-API + CoverRuntime over real WebRTC

Bundles `src/session.ts` (and, for cover, the `CoverRuntime`) with
`bun build --target=browser`, drives N browser pages with a Node-side
SDP/ICE relay via `page.exposeFunction`.

- `entry.ts` + `mesh.mjs` — the store-free session API mesh: real handshake,
  byte-exact multi-chunk messaging, and a full sparse-PQ OFFER/ADVANCE/ACK
  healing exchange to a shared epoch, at **n=2, n=3, n=4**.
  Run: `bun build entry.ts --target=browser --outfile=bundle.js --define:process.env.NODE_ENV='"production"'`
  then `PLAYWRIGHT_BROWSERS_PATH=~/Library/Caches/ms-playwright node mesh.mjs`.
- `entry-cover.ts` + `cover.mjs` — the real `CoverRuntime` over real
  RTCDataChannel lanes: fixed C×F×D authenticated dummy cover cells, a real
  receipt-subtype cover cell, and a real ratchet+PQ **message chunk decrypted
  byte-exact** over a cover slot. `cover.html` stubs `document.visibilityState`
  because headless Chromium reports the page hidden. The runtime keeps cover
  armed on a hidden page, woken by its timer worker, but a hidden page can
  still handle those wake-ups late (see `cover-timers/` below); the stub keeps
  the run off that path.
- `diag.mjs` / `index.html` — a minimal single-edge diagnostic and the shared
  page shell (process shim + bundle).

Key learning baked into the harness: the initiator must create a bootstrap
DataChannel **before** the SDP offer or no SCTP transport is negotiated and
lanes never open. In production the `main` channel plays that role.

## Latest results (2026-07-25)

- session mesh: n=2 / n=3 / n=4 all PASS.
- cover lanes: real cover cells authenticated + real chunk decrypted byte-exact.

## Removed with the named rooms (0.24.0-room.7)

The `appstack/`, `desync/` and `cover-timers/` harnesses drove the named-room
mesh (signaling protocol 7), which the SDK no longer has: signaling server
0.13.0 refuses protocol 7. They, their recorded results and the desync
follow-ups are in the history before commit `c31d5a4`.

## `frontend-audit-report.md`

The synthesized multi-agent UI/UX + v3/v4-wiring audit of `p2party.com`.
