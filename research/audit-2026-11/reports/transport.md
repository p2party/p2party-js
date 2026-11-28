TRANSPORT AUDIT — p2party-js 0.14.10 (read-only; nothing in the repo was modified)

Root for every path below: R =  (so "R/src/x.ts" is the absolute path src/x.ts).
Method: read the code; ran 5 scratch scripts (listed at the end) under bun against the real modules. No repo test files were run, nothing was run in a browser, the server repo was not read. Machine load average was ~5.6 during the timings, so absolute milliseconds are inflated; the ratios/counts are the decisive part.

## (a) Follow-up list — status decided from the code

| Item | Status | Evidence |
|---|---|---|
| Bounded reconnect controller for the signaling socket | PRESENT | R/src/utils/signalingReconnectController.ts; wiring R/src/api/signalingServerApi.ts:205-234, schedule sites :541-565, :620-638, :771, cancel :792; ladder R/src/utils/constants.ts:366-368 (1/2/4/8/15/30 s + 0-25% jitter). Backoff is bounded; attempts are not (last rung repeats forever, by design). |
| Re-dial after remote teardown / stale RTCPeerConnection reuse | PRESENT | main close -> teardown + redial R/src/handlers/handleOpenChannel.ts:454-466; disconnected 8 s grace / failed / closed R/src/handlers/handleConnectToPeer.ts:478-531; unanswered-first-offer watchdog :281-299; never-negotiated watchdog :309-339; remote DTLS cert change -> replace or re-bind R/src/api/webrtc/setDescriptionQuery.ts:300-366; re-bind deadline R/src/api/webrtc/rebindDeadline.ts:101-143. Caveat: R/src/handlers/edgeTeardownFollowUp.ts silently skips the re-dial when the socket is down. |
| Per-socket generation in introductions | PRESENT (client side; needs a generation-emitting server) | R/src/api/webrtc/peerSocketGeneration.ts:134-147; R/src/api/webrtc/baseQuery.ts:109-149, :169-170; R/src/handlers/connectionSignal.ts:43-44; R/src/handlers/handleWebSocketMessage.ts:594-595; R/src/utils/interfaces.ts:131, :177. The retire path it triggers is incomplete — finding 4. |
| Terminal handshake failures no longer re-dial forever | PRESENT | R/src/handlers/handshakeFailure.ts (terminal = reason !== "transport"); R/src/handlers/handleOpenChannel.ts:431-438 and :1094-1124; R/src/handlers/handleConnectToPeer.ts:92-101; excluded from roster requests R/src/middleware/roomListenerMiddleware.ts:302-325. Caveat: everything unclassified (including the 30 s handshake step timeout) is "transport" and re-dials with a debounce but no attempt cap. |
| Resumed channel's own pre-auth close not read as peer CANCEL | PRESENT | local-close marker respected on both sides: R/src/handlers/handleOpenChannel.ts:512-525, R/src/handlers/handleSendMessage.ts:695-720. |
| Park-budget-exhaustion close vs cancel / in-band CANCEL | PARTIAL | In-band CANCEL now exists (R/src/handlers/immediateDisposition.ts:72-125; receiver R/src/handlers/handleOpenChannel.ts:667-686). The byte ceiling now drops instead of closing (R/src/handlers/ratchetGateWait.ts:125) but the time budget still closes (:126; R/src/handlers/handleOpenChannel.ts:657-662). "Close means pause" on the sender requires the receiver's capability echo, which is sent only after the receiver authenticates (R/src/handlers/handleOpenChannel.ts:1131-1137). In exactly the park-expiry case no echo was ever sent, so the sender still classifies the close as a cancel (R/src/handlers/handleSendMessage.ts:709-710) and durably records it (:1092-1108, "Message transfer cancelled by peer"). |
| Scheduled-delivery bounds derived from the schedule | PRESENT | R/src/handlers/coverTransfer.ts:330-357 (2 cycles + lane term + margin), used as an idle budget :505-545. |
| Late boundary timer degrades and re-arms rather than parking | PRESENT | R/src/handlers/coverScheduler.ts:648-666 and :946-963. |
| baseQuery teardown without releasing scheduled receipts | FIXED for that call, path still incomplete | R/src/handlers/coverEdge.ts:219-224 — teardownCoverEdge now calls releaseScheduledReceipts itself, so R/src/api/webrtc/baseQuery.ts:156-160 does release them. Everything else disconnectFromPeer releases is still skipped there — finding 4 (verified). |
| Close-code contract 1008 / 1003 / 1011 | PRESENT with two holes | permanent set {1003,1008,1010} R/src/api/signalingServerApi.ts:139-143; classification :167-173, :712-722; 1011 is retried; self-initiated 1008/1009/1011 excluded. Holes: the onerror path nulls onclose so its code is never read (:620-638); an automatic ICE repair re-dials after a permanent refusal — finding 13. Comment at :126-138 is stale. |
| Lost-first-message race in the MAIN data-channel path | SHAPE ABSENT | Inbox is registered synchronously (R/src/handlers/handleOpenChannel.ts:307-316) before the only await ahead of handler attachment (:319, an already-resolved promise, one microtask), frames are buffered (R/src/handlers/handleHandshake.ts inbox.queue in deliverHandshakeFrame/recv), getStats is awaited only inside runHandshake. The intermittent hang itself was not reproduced or root-caused. |
| Sender-side resume of a file transfer across a page reload | PRESENT (read only, not exercised in a browser) | durable outbox claim path R/src/handlers/handleSendMessage.ts:1781-1814; resume API R/src/index.ts:945-1056; trigger on authentication R/src/middleware/roomListenerMiddleware.ts:203-224; R/src/handlers/outboxCoordinator.ts; retention 24 h, lease 30 s R/src/db/outboxStore.ts:15-17. A transfer interrupted while still staging is not resumable (:207, :257). The status doc's "unsupported" is out of date. |
| Peers told when someone leaves a room | ABSENT | No departure message type in R/src/utils/interfaces.ts (only the outbound leaveRoom request, :10-16); R/src/handlers/peerRosterDelta.ts:39-41; snapshots only replace knownPeers (R/src/reducers/roomSlice.ts:751-760); a peer is removed only by transport teardown (R/src/api/webrtc/disconnectFromPeerQuery.ts:139). A closed tab is noticed after ICE consent loss plus the 8 s grace; "left" and "lost" are indistinguishable. |

## (b) New findings, ranked

**1. HIGH — efficiency/reliability — receive cost per chunk grows with the transfer (quadratic). VERIFIED.**
R/src/db/db.worker.ts:1323-1479 (storeReceiveChunkLocked: full cursor scans at :1365-1383 and :1429, layout re-validated and re-sorted each time), wrapper :1486-1548, fsync per chunk :1190.
Scenario: every received chunk re-reads every chunk record already held for that file, twice, plus 5 indexedDB.open calls and 5 transactions. Counted on the real worker handler:
```
chunk #  1 (already held:   1): cursor advances=   2 indexedDB.open=5 transactions=5
chunk #100 (already held: 100): cursor advances= 200 indexedDB.open=5 transactions=5
chunk #399 (already held: 399): cursor advances= 798 indexedDB.open=5 transactions=5
total cursor advances for 400 chunks: 159600  (N^2 = 160000)
```
Timing under fake-indexeddb (which over-penalises cursors, so shape only): 16.87 -> 101.14 -> 257.43 -> 497.42 ms/chunk for chunks 0-250, 250-500, 500-750, 750-1000. A 1 GiB file is 19,270 cells at the default 0.9 fill, i.e. ~3.7e8 cursor advances; in a real browser that is my estimate of tens of minutes of cursor time, not a measurement. Likely consequence (suspected, not run): the sender's 10 s stall escape (R/src/handlers/handleSendMessage.ts:131-135) then overruns the receiver's 64-frame queue budget and the channel is closed.
Fix: keep a running manifest (count, savedSize, uniformSize) in the messageData row or worker RAM under the existing per-root lock and validate the new chunk in O(1); keep one DB connection open; group-commit the flush.

**2. HIGH — speed — sender computes each Merkle proof in O(N) on the main thread, once per chunk. VERIFIED.**
R/src/handlers/handleSendMessage.ts:255-264 and :1266-1275 calling R/src/cryptography/merkle.ts:106 (copies all leaves and rebuilds per call).
```
leaves=  1000   2.84 ms/proof  -> whole first pass ~ 2.8 s of proof CPU
leaves=  4000  10.74 ms/proof  -> whole first pass ~ 42.9 s of proof CPU
leaves= 16000  42.23 ms/proof  -> whole first pass ~ 675.7 s of proof CPU
leaves= 19270  51.13 ms/proof  -> whole first pass ~ 985.3 s of proof CPU
```
Scenario: a 1 GiB send spends ~16 min in proofs (about 1 MiB/s ceiling regardless of link) in ~50 ms main-thread blocks; at the 10 GiB protocol limit it is roughly 100x worse.
Fix: build the tree once and emit all sibling paths in one O(N log N) pass at staging time, in the worker.

**3. HIGH — reliability — every signaling socket drop restarts ICE on all edges while the socket is down, and the un-sendable offer is never rolled back. READ (this is the hunt's P1, still open, and wider than described).**
R/src/middleware/keyPairListenerMiddleware.ts:86-88 -> R/src/utils/roomRequestCoordinator.ts:611-633 (timer.expire() for every room) -> R/src/handlers/handleWebSocketMessage.ts:304-333 (drop TURN creds, applyRoomConfiguration restartIce:true) -> R/src/api/webrtc/applyIceConfiguration.ts:59-61 -> R/src/handlers/handleConnectToPeer.ts:347-391 (setLocalDescription, then send fails with "WebSocket is not open" from R/src/api/signalingServerApi.ts:825; the catch at :386-388 only logs).
Scenario: in any room with server-issued TURN credentials, a WebSocket blip leaves every PC in have-local-offer. Data keeps flowing, but nothing re-sends or rolls back: later negotiationneeded is skipped (:349), the impolite side ignores every incoming offer (R/src/api/webrtc/setDescriptionQuery.ts:186-217) and drops its candidates (R/src/api/webrtc/setCandidateQuery.ts:48), so the next real network change can only be healed by the 8 s teardown and a full rebuild.
Fix: do not expire credentials or restart ICE on socket loss; if an offer cannot be sent, roll back and re-run the restart once the socket is verified again.

**4. MEDIUM-HIGH — reliability/security — the generation-retire path closes the transport without the teardown disconnectFromPeer performs. VERIFIED.**
R/src/api/webrtc/baseQuery.ts:156-160 versus R/src/api/webrtc/disconnectFromPeerQuery.ts:73-117 and :139-159.
Scratch test driving the real baseQuery with a changed generation from a `connection` frame:
```
{"oldTransportRetiredAndReplaced":true,"orchestratorTicksIn120msAfterRetire":21,"oldRatchetStateStillAttached":true,"oldRatchetRootKeyZeroed":false,"oldPqRuntimeDestroyed":false}
```
Scenario: each time a peer reloads or opens a second tab, the old edge's PQ-healing interval (1 s in production) keeps running forever holding the old PC, ratchet and PQ secrets un-wiped; gate, handshake inbox, re-bind deadline, data-channel registry and Redux peer/handshake status are also left as they were. The same direct close exists at R/src/handlers/handleOpenChannel.ts:1116.
Fix: route this path through the same teardown function as disconnectFromPeer.

**5. MEDIUM — reliability/efficiency (mesh scaling) — one flaky edge restarts ICE across the whole room. READ.**
R/src/handlers/handleConnectToPeer.ts:185-222 (every ICE disconnected/failed issues a `room` request) and R/src/handlers/handleWebSocketMessage.ts:271-279 (every accepted room response applies restartIce:true to every live PC, no "unchanged" check).
Scenario: in an N-peer room one peer's blip makes each of the other N-1 peers restart ICE on all their edges, from both ends (glare); every signaling reconnect does the same. It also feeds finding 6.
Fix: restart only the failing edge; apply new ICE servers without a restart on connected edges.

**6. MEDIUM — efficiency — RTK Query mutation cache entries are never released. VERIFIED.**
No `.reset()` or `track: false` anywhere in R/src; about 60 `.initiate(` sites (R/src/index.ts 21, R/src/handlers/handleConnectToPeer.ts 11, R/src/handlers/handleWebSocketMessage.ts 8, ...), hit per ICE candidate, SDP, roster request and message.
```
dispatched 1000 mutations -> retained cache entries: 1000; last batch 1000 took 113 ms (113 us/dispatch)
dispatched 5000 mutations -> retained cache entries: 5000; last batch 4000 took 2467 ms (617 us/dispatch)
dispatched 20000 mutations -> retained cache entries: 20000; last batch 15000 took 36755 ms (2450 us/dispatch)
```
Scenario: a long-lived tab in a busy mesh gets steadily slower on every signaling frame.
Fix: `initiate(args, { track: false })`, or plain thunks.

**7. MEDIUM — privacy — what the signaling server and TURN learn. READ.**
- Stable identity public key in the WebSocket URL query (R/src/utils/signalingServerBoundary.ts:11-18; R/src/api/signalingServerApi.ts:453-463), so it lands in proxy and access logs.
- The raw 32-byte room capability is sent as `roomUrl` in `room` and `leaveRoom` frames (R/src/utils/roomRequestCoordinator.ts:88-102; R/src/utils/interfaces.ts:10-16, :47-54), not a hash.
- SDP and every ICE candidate go in clear JSON with fromPeerPublicKey; default is iceTransportPolicy "all" with stun.p2party.com (R/src/reducers/roomSlice.ts:262-278). There is no SDK-level relay-only switch or candidate filter; a caller can pass rtcConfig.iceTransportPolicy "relay".
- The TURN username embeds the identity key (R/src/utils/signalingAuth.ts:140-149).
- Roster requests disclose end-to-end outcomes: excludedPeerIds = peers that failed PIN/policy with me, targetPeerIds = members I am not yet authenticated with (R/src/middleware/roomListenerMiddleware.ts:302-357).
Fix: send the key only in the first frame, use a domain-separated hash as room locator, add a relay-only option, and drop the reasoned exclusions.

**8. MEDIUM — privacy — the room capability is left in plaintext localStorage forever. READ (grep: no removeItem for it anywhere).**
R/src/middleware/roomListenerMiddleware.ts:377-382 writes key `<capability hex>-onlyConnectWithKnownPeers`; read in R/src/reducers/roomSlice.ts:517-579. Leaving or purging a room does not remove it; publicKey/peerId/challenge/signature are also plaintext there (R/src/middleware/keyPairListenerMiddleware.ts:47-85).
Fix: keep the flag in the room's IndexedDB row and delete it on leave/purge.

**9. MEDIUM — reliability — ICE repair inside a `candidate` frame waits for a room response that is queued behind itself. READ (hunt's P2, still open).**
R/src/handlers/handleWebSocketMessage.ts:691-697 awaits setCandidate inside the strictly serial ingress queue (R/src/utils/signalingIngressQueue.ts); on a failed addIceCandidate R/src/api/webrtc/setCandidateQuery.ts:85-107 awaits ensureFreshIceConfiguration, i.e. a room response.
Scenario: all signaling ingress stalls for the 15 s response timeout; in a busy room the 128-frame backlog then self-closes the socket with 1008 (R/src/api/signalingServerApi.ts:493).
Fix: run the repair outside the ingress task.

**10. MEDIUM — efficiency — per-chunk sender pipeline. READ.**
Before the first byte is sent the file is read three times (whole-file hash, staging, self-copy: R/src/utils/splitToChunks.ts:189, :216-292, :319-345) and needs ~2.2x its size in IndexedDB. Per chunk: staged write, read back, self-copy write, read again at send (R/src/handlers/handleSendMessage.ts:215), a second full-row write to store the proof (:284-299), and a full 62 KiB row fetched per receipt only to learn its index (R/src/handlers/handleReadReceipt.ts:136). No transfer lists are used for chunk buffers (R/src/db/api.ts:109-120), and the worker opens and closes IndexedDB on every call.
Fix: transfer buffers, hold the connection, write the proof at staging, return index-only for receipts.

**11. MEDIUM — efficiency — Redux cost grows with room history. VERIFIED (real reducer, no listeners or subscribers).**
R/src/middleware/roomListenerMiddleware.ts:398-415 (one setMessage per stored message on room open); R/src/reducers/roomSlice.ts:1004-1015; two dispatches per received chunk at R/src/handlers/handleMessageQueueing.ts:421, :441; roster reconcile on every setMessage at R/src/middleware/roomListenerMiddleware.ts:567.
```
M= 1000 stored messages: hydrate 251 ms; per-chunk pair on a message 500 back: 0.526 ms
M= 4000 stored messages: hydrate 4715 ms; per-chunk pair on a message 500 back: 1.249 ms
M= 8000 stored messages: hydrate 20772 ms; per-chunk pair on a message 500 back: 2.372 ms
```
Fix: hydrate in one action, key messages by id, throttle progress dispatches.

**12. MEDIUM-LOW — speed — backpressure is 25 ms polling, not events. READ.**
R/src/handlers/handleSendMessage.ts:332-337 (bufferedAmount >= 1 MiB) and :151-168 (receipt window); R/src/utils/constants.ts:21. No bufferedAmountLowThreshold/onbufferedamountlow anywhere. Scenario: in a hidden tab timers clamp to about 1 s, so sending drops to roughly one buffer or one 32-chunk window per second. Fix: onbufferedamountlow and resolve window waiters from the receipt handler.

**13. LOW-MEDIUM — reliability — an evicted tab re-takes the identity on its next ICE blip. READ.**
R/src/handlers/handleConnectToPeer.ts:195-201 dispatches connectWebSocket; R/src/api/signalingServerApi.ts:153-158 and :304 clear the permanent-close flag on every connect. Scenario: two tabs of one identity can evict each other back and forth after a 1008. Fix: only an explicit user connect clears the flag.

**14. LOW-MEDIUM — reliability — storage failure on receive is silent. READ.**
R/src/db/db.worker.ts:1400-1410 and R/src/handlers/handleReceiveMessage.ts:67-80: an OPFS failure falls back to IndexedDB, and a quota failure is answered with a decoy receipt, so the sender only sees "ended without receiver confirmation" after its retries. The receiver has no quota preflight (only the sender does, R/src/utils/splitToChunks.ts:157-170) and nothing calls navigator.storage.persist(). Fix: an explicit storage-full disposition frame and a receiver preflight.

**15. LOW — privacy/reliability — scheduled cover stops whenever the page is hidden. READ.**
R/src/handlers/coverRuntime.ts:443-477. A network observer sees tab visibility as cover on/off; a hidden receiver cannot acknowledge, so the sender's idle budget expires. The `freeze` listener is on window and I believe that event fires on document only (not tested). Also minor: R/src/api/webrtc/peerSocketGeneration.ts:99-104 has no production caller, so the retired-generation map only grows; R/src/handlers/handleWebSocketMessage.ts:780 logs whole unknown server frames unconditionally.

## (c) Checked and found sound / not examined

Checked and found sound (by reading):
- Handshake inbox buffering and lease checks; negotiation mutex release-when-idle; awaitPcOperation wrappers around every SDP/ICE operation; the monotone retired-generation decision.
- Reconnect ladder state machine and jitter; heartbeat watchdog (wall clock plus wake events); self-initiated closes excluded from the permanent-close policy.
- DB worker client rejects all pending calls on worker error; bounds on pending ICE (64 per edge / 1024) and on the ingress queue.
- OPFS ordering (bytes flushed before the have-set record), short-write loop, 8-handle cap, per-root lock plus navigator.locks plus cross-worker lease.
- Resumed-file integrity: per-chunk Merkle verification, dedup, layout validation. There is no whole-file hash check after reassembly; the receiver never calls hashFileStreaming.
- Stale ratchet-persistence owner fence; channel closing mid-send returns to the reconcile loop; outbox lease fencing; devTools disabled; no WebSocket relay fallback for message data.

Not examined:
- R/src/blindRendezvous and R/src/cryptography (out of scope; getMerkleProof was only timed). Whether chunkIndex in metadata is bound to the proven Merkle position is a crypto question I did not check.
- handshakeCore / pqHealingRuntime internals, coverScheduler slot arithmetic, the remoteTransportChange decision table in depth.
- roomEdgeBudget, roomLeaveCoordinator, disconnectFromRoomQuery, reconcile.ts, outboxStore internals, R/src/index.ts after line 1075, R/src/db/db.worker.ts outside the receive path.
- Whether IndexedDB rows other than ratchet sessions are encrypted at rest (staged file plaintext is not, per the code comments).
- Real-browser behaviour and the server's actual contract.

Scratch files (all under <scratch>/transport-audit/):
- <scratch>/transport-audit/receive-cursor-count.ts
- <scratch>/transport-audit/receive-quadratic.ts
- <scratch>/transport-audit/merkle-proof-cost.ts
- <scratch>/transport-audit/basequery-retire-leak.test.ts
- <scratch>/transport-audit/rtk-mutation-leak.ts
- <scratch>/transport-audit/redux-history-hydration.ts