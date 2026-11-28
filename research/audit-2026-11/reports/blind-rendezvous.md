READ-ONLY AUDIT REPORT: blind rendezvous prototype + uncommitted diff

Repo root for every file:line below:  (PROTO = src/blindRendezvous/prototype). Nothing in the repo was modified; `git status --short | md5` was 75048ac3a18b67b163a819e777fe02c0 before and after. All scratch work is under <scratch>/rendezvous-audit/ .

Two disclosures first:
- My first test run used the literal command from the notes/docs (`bun test tests/blindRendezvous`). Bun treats that as a substring filter, so it also ran gitignored snapshot copies under docs/e2e/runs/publication-audit-2026-09-09/, whose wasmLoader fell back to `fetch("https://cdn.p2party.com/@0.14.9/libcrypto.wasm")` (HTTP 404, about 72 times). That was an unintended breach of "no external network requests". All later runs used the anchored `./tests/...` form.
- One scratch run (provider tests against a reverted provider) spun at 99% CPU for about 3 minutes before I stopped it; it may have slowed concurrent auditors briefly. My timing numbers below were taken on a shared, loaded machine and run once; treat absolute milliseconds as indicative, ratios as the result.

## (a) State of the uncommitted work

HEAD is 1142905 on master. The working tree has 11 modified tracked files (7 under PROTO, 4 tests; 695 insertions, 53 deletions), plus untracked `research/` and two new tests (`carrierSchedulerDelay.test.ts`, `webrtcProvider.test.ts`). It is a port of the working-tree patch from the sibling worktree `p2party-js-privacy` and contains everything the notes describe: cover-upload custody receipts, the receipt-queue race fix, the overdue-timer guard, the lost-HELLO fix (transport installed at channel adoption, 16 MiB / 1,024-frame cap), stop-during-handshake guards in index.ts, and an optional `allocationAdmission` hook with persisted quota key.

- `bun run typecheck`: exit 0, both tsconfigs.
- `bun test ./tests/blindRendezvous`: 607 pass, 0 fail, 3,499 expects, 42 files (three runs, 11.6-11.8 s, zero EADDRINUSE).
- The notes' 618 / 3,568 / 42 is real but belongs to the other tree: I reproduced it exactly in `p2party-js-privacy`. The 11-test gap is latency-stage tests master does not have (carrierRuntime 16 vs 17, pairDriver 12 vs 13, storeCore 30 vs 33, storeSqlite 13 vs 19).
- The literal command gives 1,129 pass / 98 fail / 36 errors over 124 files here (all failures in the snapshot copies).

Missing or contradicted relative to the notes:
- Master lacks the latency-stage store work (fast hex codec, precomputed finalized rows) that every number in the notes was measured on. No browser/E2E figure in the notes was measured on this tree.
- None of the four docs files was touched by the diff.
- The copy-on-write fix was applied to allocation only (finding 6).
- The index.ts changes have no test (finding 14).
- The admission gate is store-core only: `storeServer.ts` never passes it, and the stock client always sends a 32-byte zero token (storeClient.ts `allocate`), so a gated store cannot be used by the shipped client.
- The notes' own eight-browser pilot had the repaired sources doing worse (30/32 vs 32/32 exchanges, 455 vs 197 missed uploads) and says the repairs "are not ready for a release claim". Findings 1 and 3 give two concrete mechanisms; I did not isolate the pilot's cause.

## (b) Findings, ranked

**1. HIGH, reliability (regression in the diff). Overdue guard plus read-once marking: a late timer loses a window permanently; a throttled tab stops reading entirely.**
PROTO/carrierRuntime.ts:705-713 (guard, applied to READ too), 660-666 (`#nextEvent` silently skips past events), 1047-1048 (`#readWindows` never re-reads).
Scenario: one read timer fires 201 ms late; that window is never scanned, and with no retransmission in PairDriver a HELLO/OFFER in it is gone until the caller's deadline. In a background tab with 1 s timer alignment the client sends no GETs at all.
VERIFIED (timer-model simulation on the real runtime and store, same test on a copy with the guard reverted; not a real browser):
```
with guard:    one read 201 ms late -> readerReceivedOperations 0, readerScanEventsForW1 0
guard reverted:                        readerReceivedOperations 1, readerScanEventsForW1 1
with guard:    every timer 201 ms late -> 0 requests/window   (reverted: 10/window, 6 GET)
with guard:    1 s aligned timers, 6 phases -> GET 0/window in all 6, total 0-2/window
guard reverted: 1 s aligned timers -> GET 6/window in 3 of 6 phases, total 3-9/window
```
Fix: keep the guard for uploads, but make reads recoverable (carry an unread window to the next read slot with a bounded backlog; mark `#readWindows` only after a finalized scan) and surface a caller-visible "suspended" state.

**2. HIGH for any non-loopback deployment (shipped entrypoint binds 127.0.0.1), security. Unauthenticated appends run on the single mutation queue and load a whole window each; the admission hook does not cover them.**
PROTO/store/storeCore.ts:816, 838-843, 1240-1249.
Scenario: `admission: null` appends naming an already finalized window cost a full-window load before the signed `window-finalized` answer, on the same FIFO as allocation, real appends and `finalizeDue`. About 1.6 MB of such POSTs stalls the store for seven windows.
VERIFIED (SQLite persistence):
```
coverAgainstFinalizedWindow: status window-finalized, 141.3 ms each
baselineAllocateMs 1 ; allocateBehind200UnauthenticatedAppendsMs 28370
coverFarFutureStatus unallocated-cover ; coverAncientStatus window-finalized
```
What the gate actually enforces (READ, lines 683-716, plus tests): when configured, one lease per returned quota key per window, fail-closed on throw or non-32-byte key, exact replay returns the same lease. It runs inside the FIFO after a window load, covers allocation only (not append, token issue, witness or GETs), and persists the grant id next to the allocation ordinal in the window row.
Fix: answer `admission === null` and out-of-range windows from the clock alone, outside `#serialize`; bound queue depth and shed with 503; cap in-flight requests per connection.

**3. HIGH, reliability (regression in the diff). `fail()` now discards frames that were already delivered when the peer closes gracefully.**
PROTO/webrtcProvider.ts:493-508.
Scenario: peer sends a multi-frame message and closes (or stops its run); the receiver is mid-`recvMessage`, so later frames are queued when `close` fires and are wiped. There is also no backpressure (no `bufferedAmount` use), so a receiver slower than the sender hits the 16 MiB / 1,024-frame cap and the channel is killed.
VERIFIED (three app frames, then close, then three reads):
```
current:  ["rejected: data channel closed" x4]
reverted: ["frame[1]","frame[2]","frame[3]","rejected: data channel closed"]
```
Fix: on remote `close`, keep queued frames readable and reject once drained; clear the queue only on overflow, local close or certificate mismatch.

**4. MEDIUM, privacy and doc-overclaim. Witness POST/GET timing depends on trial-decryption hits and on the awaited application callback.**
PROTO/carrierRuntime.ts:1092-1109; PROTO/index.ts:875 (`onOperations: driver.ingest`, which includes pair crypto and ICE gathering). Not addressed by the diff. docs/blind-rendezvous-two-store-prototype-design.md §3a item 6 (lines 154-157) and docs/blind-rendezvous-two-store-prototype.md:553-555 say witness timing is independent of user traffic.
VERIFIED on this tree with the retained diagnostic (`research/fosdem-2027/carrier-privacy.test.ts -t "diagnostic causal"`):
```
stores 2: witnessesWhileCallbackPending [0,0] -> witnessesAfterCallback [2,2]
stores 1: [0] -> [0]
```
Fix: send the witness pair from a scheduled grid event, unconditionally with cover, never after `await onOperations`.

**5. MEDIUM, security. Custody detection is evaded by delaying the `stored` ack past the client's scan.**
PROTO/storeClient.ts:881-906, 1660-1712; PROTO/carrierRuntime.ts:853-891, 1047.
Scenario: a withholding store signs `stored` but releases the response after the client scanned that window (request deadline is one full window, so there is 0.7-1.5 s of room). The client deletes the entry from its outbox, records a receipt nobody checks, and never rescans. Single-store: the operation is silently lost with no fault. prototype.md:287-292 ("looks usable for exactly one window") assumes prompt acks.
VERIFIED at client level; the runtime's no-rescan is READ:
```
scanStatus finalized, lateAckStatus stored, faultsAfterThreeLaterWindows [], faultsAfterExplicitRescan ["custody-breach@0"]
```
Fix: treat an ack arriving after the window's read offset as unanswered (entry stays queued), or check late receipts against the retained verified chunk hashes; purge receipts by age.

**6. MEDIUM, correctness (half-applied fix). Append and finalize still mutate a loaded window before `saveWindow` commits.**
PROTO/store/storeCore.ts:922-923, 1083-1084 (allocation was fixed at 742-751).
Latent with the two adapters on master (both copy on load); live with any caching adapter. Using the same `FailingCache` adapter as the diff's own test, VERIFIED:
```
appendOutcome "threw: injected saveWindow failure", slotsAfterFailedAppend 1, retryStatus "already-present",
finalizeOutcome "threw: ...", finalizedInCacheAfterFailedSave true, servedAfterFailedSave "finalized"
```
A never-persisted checkpoint is served; after a restart the window would be re-finalized with fresh random dummies, i.e. an honest store equivocates.
Fix: the same copy-on-write in both paths, with tests.

**7. MEDIUM, security. Witness route: unauthenticated, any window, first-come cap, quadratic fill, never deleted.**
PROTO/store/storeCore.ts:1206-1223.
VERIFIED (SQLite):
```
farFutureWindowsStored 500, heldForChainStart 4096, genuineRecordHeldAfterPrefill false,
fill4096Ms 59272, lastInsertMs 29.91, rejectedGenuineMs 27.56
```
Anyone can pre-fill a window so genuine split-view evidence is dropped, and each later POST costs about 28 ms on the mutation queue.
Fix: accept only windows near the chain tip, UNIQUE insert instead of load-all-and-compare, cap per witnessed store, sweep.

**8. MEDIUM, reliability. `PairDriver.ingest` is documented non-reentrant, but the runtime does not serialise calls.**
PROTO/pairDriver.ts:475-477, 751-766; PROTO/carrierRuntime.ts:1098; PROTO/index.ts:431-448.
Trigger: an ingest longer than one window (`acceptOffer`/`createOffer` wait for ICE gathering, up to 15 s; harnesses run 1 s windows) and a fresh operation in a later window (a third capability holder, or the peer's new PRESENCE after a reload). Two honest parties alone do not trigger it.
VERIFIED (gated `acceptOffer` with the real provider's once-only semantics):
```
acceptOfferCalls 2, phases [... "accepted","failed","offer-opened","answered","handoff"],
failure "local answer unusable: acceptOffer() may only be called once"; sequential control: no failure
```
Callers are rejected with a failure while the session starts anyway.
Fix: chain `ingest` calls in the composition and mark an operation in-flight before awaiting its handler.

**9. MEDIUM, efficiency. Master still has the slow store path the notes' numbers do not include.**
PROTO/store/storeSqlite.ts:69-79 (per-byte hex codec, whole-window JSON document); storeCore.ts read path 1091-1193.
VERIFIED (full cohort, 40 appends):
```
appendMsFirst 2.27, appendMsLast 114.04, appendMsTotal40 2237, readChunkMs 143.1, finalizeFullMs 184, finalizeIdleMs 221
```
At 6 GETs per client per window that is roughly 6.9 s of store CPU per 4 s window for eight readers. The fix exists unmerged on the latency branch.

**10. MEDIUM, doc-overclaim. The 59.7 GB/day figure is the idle floor; a busy window is twice the size; still no sweep.**
docs/blind-rendezvous-two-store-prototype.md:620-627 and §9; design doc lines 689-697. No DELETE exists anywhere in storeSqlite.ts, and slots are kept beside the finalized chunks.
VERIFIED: idle window row 2,763,134 bytes (matches the docs exactly); full-cohort window 5,534,628 bytes, so about 119.5 GB/day under load, contradicting "padded ... whether or not anything real was appended".
Fix: drop `slots` at finalization, store binary, add the retention sweep (and one for `witness`).

**11. MEDIUM, efficiency. The client re-verifies its whole observed checkpoint chain on every scan.**
PROTO/storeClient.ts:1593-1623; src/blindRendezvous/publicWindow.ts:721-790, 936 onward.
VERIFIED, ms per scan per store by number of observed checkpoints: 1-10: 10.5; 60-70: 43.6; 120-130: 76.4; 190-200: 113.8; 250-260: 147.4; 290-300: 149.2 (plateau at the 256 cap, about 17 minutes of uptime).
Related, READ: `knownOperations` in pairDriver.ts:512, 731-738 is unbounded and `coreReduce` runs over all of it per ingest; `#request` (storeClient.ts:1162) has no response-size cap.
Fix: verify only the new link against a cached verified tip.

**12. MEDIUM, privacy. Request count per window now depends on main-thread lateness; "thirteen, always" no longer holds.**
PROTO/carrierRuntime.ts:660-666, 705-713; prototype.md:191-195.
A skipped allocation emits no `missed` event and makes all five appends of the next window go out with `admission: null`, a store-visible distinct class. Mechanism VERIFIED (finding 1 output: on-time 13/window; late 0-2/window; the allocation skip produced five `unallocated-cover` events and no event of its own). That the lateness correlates with for-me processing right after the read at offset 600 is SUSPECTED only; the pilot's 197 to 455 is consistent but unexplained.
Fix: decide and document one policy (late-but-sent vs dropped), and emit an event for every skipped slot.

**13. LOW-MEDIUM, privacy. Session failure disarms the whole carrier schedule.**
PROTO/index.ts:641-670 (`#startSession` catch calls `this.stop`).
Both endpoints go silent at instants set by the pair's handshake (60 s channel/connect timeouts start at handoff on both sides), which a store can join. `createSession` and `sendMessage` have no deadline, so a peer that stalls mid-handshake hangs the caller. READ.
Fix: a fixed participation lifetime independent of session outcome.

**14. LOW, correctness (tests). The index.ts changes are untested; two provider tests do not exercise the fix.**
VERIFIED: with index.ts reverted, all 160 prototype tests pass. With webrtcProvider.ts reverted, "certificate mismatch sends no protocol data..." and "consuming frames releases the queue budget" still pass.
The rest are non-vacuous, each failing on revert: receipt race (1), cover custody (2), skew 201 and 9000 ms (2), early HELLO, channel adoption, aggregate byte cap, allocation copy-on-write.

**15. LOW, doc-overclaim and process.**
- The documented command `bun test tests/blindRendezvous` (prototype.md:598, handoff.md:308, session-fix.md) does not reproduce here and reaches the CDN (VERIFIED, see disclosures); use `./tests/blindRendezvous`.
- Counts are stale: 580/581 tests in 40 files vs 607 in 42.
- handoff.md:269 says the prototype branch is "not merged"; it is on master.
- The design doc's "one fixed POST and one fixed GET ... so the trace stays fixed" (lines 668-670) contradicts its own item 14.
- None of the four docs mentions the overdue guard, cover receipts, the admission hook or the lost-HELLO fix.

## (c) Checked and found sound / not examined

Sound:
- Receipt-race fix: receipts are claimed synchronously before the first await.
- Cover receipts: the post-ack path is identical for real and cover.
- Guard boundary is inclusive at 200 ms as coded.
- Lost-HELLO fix: one transport per channel, installed at adoption.
- Admission hook semantics as listed in finding 2, including byte-identical replay after SQLite restart and one grant consumed under concurrency.
- `saveWindow` atomicity: single upsert, WAL, synchronous FULL.
- Lease and append signatures bind store, profile, window, class, ordinal and object hash; slot replay answers `already-present` / `slot-conflict`.
- HTTP body cap and constant 400/404; loopback bind and port 5001+ in storeServer.ts.
- The on-time shape is 13 requests per window (1 token, 1 allocation, 5 appends, 6 GETs) and survives a custody breach.
- One store emits no witness traffic.

Not examined:
- Any real-browser or E2E run (docs/e2e/blind-two-store, the one-store smoke, the eight-browser pilot). Findings 1 and 3 are therefore not confirmed in Chromium.
- `research/fosdem-2027/admission/` beyond its wiring (server.ts:76-86, auth.ts:293-308); the classifier and experiment code.
- The non-prototype library under src/blindRendezvous apart from publicWindow.ts chain verification; src/session.ts.
- Parts of pairDriver.ts (about 270-465, 1085-1156, 1855-1920), transportCandidates.ts, storeWire.ts codecs.
- Cryptographic soundness of the envelope/KDF and constant-time behaviour.
- The `p2party-js-latency` worktree.
- ESLint.
- The cause of the pilot's higher missed-upload count.

Scratch tests that produced the outputs above:
- <scratch>/rendezvous-audit/copy/tests/blindRendezvous/prototype/auditRuntime.test.ts
- <scratch>/rendezvous-audit/copy/tests/blindRendezvous/prototype/auditStore.test.ts
- <scratch>/rendezvous-audit/copy/tests/blindRendezvous/prototype/auditStore2.test.ts
- <scratch>/rendezvous-audit/copy/tests/blindRendezvous/prototype/auditClient.test.ts
- <scratch>/rendezvous-audit/copy/tests/blindRendezvous/prototype/auditPairDriver.test.ts
- <scratch>/rendezvous-audit/copy/tests/blindRendezvous/prototype/auditWebrtc.test.ts

Revert copies are the sibling directories `rev-carrierRuntime`, `rev-storeClient`, `rev-webrtc`, `rev-index` and `rev-cow` in the same scratch folder.