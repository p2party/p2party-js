AUDIT REPORT: research/fosdem-2027/ (archive consulted read-only at ../research/fosdem-2027/)

Overall: no critical finding. The prose is mostly well hedged and the headline numbers reproduce exactly from raw data. The real problems are (1) the observer experiment cannot support its framing and may contain an inverted signal it was built unable to see, (2) the PIR client folds unauthenticated data into its state, (3) the PoW parameter space cannot reach a defensible price. Nothing inside either repo/research directory was modified (verified: `git status --short research` still `?? research/`, no file newer than today in either tree). All scratch output is under <scratch>/research-audit/ . No network, no installs, no port below 5000.

Path prefix used below: R = research/fosdem-2027

## Findings (ranked)

**1. HIGH | methodology | R/experiment/classify.mjs:102-118; R/investigation-2026-09-08.md:24; R/experiment/RESULTS.md:62-67**
The "0.318 | 0.318" healthy AUROC is a coincidence, and the test design cannot see the signal that is probably there. Both rows equal 61/192, but from different features and different batches: baseline selected arrivalNegativeMAD (held-out 26/96, 35/96); repair selected durationNegativeMAD (36/96, 25/96) after a training round in which all four features were below 0.5 (best 0.4167) - the rule takes the max even when everything is below chance. The permutation test is one-sided (`>=`, line 117), so a consistently below-chance score is reported as "no attack". Pooling all 16 batches with no feature selection, partners' arrival residuals are less similar than non-partners': arrival correlation mean AUROC 0.398, below 0.5 in 12/16 batches. An attacker simply flips the sign. This is post hoc, unadjusted for 4 features (about 0.08 Bonferroni), mechanism undetermined (WebRTC role asymmetry and one-window lag both tested and do not explain it). It matters because RESULTS.md:3 "did not establish relationship inference" reads as reassurance, while the data lean the other way. With 2 held-out batches the null SD is about 0.11, so only AUROC above roughly 0.68 could have reached p<0.05.
Fix: pre-register a two-sided statistic (|AUROC-0.5|, sign fixed from training), rerun with at least 16 batches per condition, and state in the investigation table that the two 0.318 values come from different features.
Evidence: VERIFIED (recomputed from archive traces; my reimplementation reproduces the frozen report with max abs diff 0, so there is no label inversion bug).
```
lag 0 window(s): mean AUROC over 16 batches 0.398; healthy 0.348; delay 0.449; below 0.5 in 12/16; two-sided randomization p=0.0200
lag 1 window(s): mean AUROC over 16 batches 0.447; ... two-sided randomization p=0.2230
```

**2. HIGH | crypto-correctness | R/invitations/pir/piano/client.go:198-222 (Recover), :113-140 (Ingest); R/invitations/pir/run.mjs:63-75**
The Piano adapter accepts any 1,024-byte answer, caches it, and uses it to program the refreshed hint; setup chunks are also ingested without checking the embedded Merkle paths. Authentication exists only in the Node harness, after all four queries. A garbage answer therefore silently poisons later honest queries. RESULTS.md:46 says poisoned state is "not shown" safe; I am showing it is unsafe. Reasoned but not demonstrated: a store that corrupts record i during setup makes a later lookup fail with probability 1 if the target is i and about 1/chunkSize otherwise, so any observable reaction to authentication failure (no room join, re-setup) is a selective-failure oracle.
Fix: verify every record against the pinned root during Ingest (all n records are downloaded anyway, so failure is target-independent), and verify each online answer before it touches hint or cache state.
Evidence: VERIFIED for poisoning (scratch Go test against a copy of the sources, archived Go 1.27.1); SUSPECTED for the oracle.
```
garbage answer accepted without error: wrong record returned=true; cached repeat still wrong=true; later honest-server query via refreshed hint found=true wrong=true
```

**3. HIGH | security | R/admission/auth.ts:78,83,95,245-246; R/admission/pow.ts:37-51**
The PoW knob has no defensible setting. Acknowledged in the docs: 8 x 2^20 hashes buys all 8 slots for 196-256 s (33k-43k H/s, under 11% of one tab). Not acknowledged: (a) at the hard ceiling of 24 bits, full capture still costs only 524k-685k H/s (under two desktop tabs at the recorded 400-438k H/s), while an honest desktop would hit the 15 s cutoff about 69% of the time (about 22% at 22 bits, 0.3% at 20); (b) 4096 x 2^20 hashes (17-22 M H/s; a fraction of one GPU by my estimate, not measured) fills the global grant table, and honest clients then get 429 `grant-capacity` only after spending their work, because the capacity check follows PoW verification; (c) the shipped solver yields with `setTimeout(0)` every 4,096 hashes, which Chromium clamps to about 4.8 ms, costing honest clients about 30% that an attacker's native solver does not pay.
Fix: drop the yield inside the dedicated Worker (termination already gives cancellation); reject at /challenge when the table is full; treat SHA-256 hashcash as a placeholder and say the parameter space cannot price out one desktop.
Evidence: VERIFIED arithmetic and (c) measured in a scratch Chromium Worker at 22 bits (machine shared with other auditors, so absolute rates are low; the ratio is the point). GPU and phone rates are my estimates.
```
nested setTimeout(0) cost in Worker:  4.797 ms per yield
raw noble sha256, no yields: 360495 H/s
shipped solve(): Error: work-time-limit
shipped solve(): 1200487 hashes in 4782 ms = 251059 H/s
```

**4. MEDIUM | crypto-correctness | R/admission/coupons.ts:104-195; R/admission/coupon-client.ts:68,99,112; R/admission/server.ts:86**
The coupon modules are an RFC 9497 POPRF (P256-SHA256) through @cloudflare/voprf-ts 1.0.0, not hand-rolled, and the client-side DLEQ check is mandatory in the library. But: zero tests import coupons.ts or coupon-client.ts; the coupon quota key differs from the bearer quota key, so enabling both modes gives one grant two allocations per window; the issuer public key is whatever the same server hands over (a per-client key defeats unlinkability while every proof still verifies); issuer and verifier are the same server seeing (grant, window, blinded request) then (allocation key, token, window), so the anonymity set is at most the grants issued for that window (8 slots). One-more-unforgeability rests on a P-256 discrete-log-family assumption (not post-quantum). Docs correctly say "not integrated"; nothing of "anonymous redemption" exists beyond issue/authorize/create/finalize functions - no route, hook wiring, mode exclusivity, key distribution, client fetch or persistence.
Fix: add in-repo tests, derive one quota key for both modes or make modes exclusive, and publish the issuer key out of band.
Evidence: VERIFIED (scratch roundtrip, 1 pass / 8 expects) and READ.
```
AUDIT direct-bearer quota key == coupon quota key ? false
```

**5. MEDIUM | methodology | R/invitations/updates/model.test.mjs:64-75; R/invitations/controls/run.mjs:109-121; R/invitations/fixtures/codec.mjs:54**
The "one retrieval, no retry on failure" evidence is tautological in all three places. The update test calls `retrieve()` once itself and asserts the count is 1. The browser control increments a local `requestCount` once before its single `fetch` and asserts it is 1. `retrieveOnce` is used only by its own test, never by the PIR client. RESULTS.md:44 presents these as a failure-shape invariant; they constrain the harness, not any client with retry logic.
Fix: assert on the server-side request log, against a real client path that has a retry decision in it.
Evidence: READ.

**6. MEDIUM | methodology | R/invitations/pir/run.mjs:59,72-75; R/invitations/RESULTS.md:11,44**
PIR numbers are correct but the sampling is thin. I recomputed every table cell from raw results.json and they match (chunk 64/256/1024, reads 16/64/256, query 128/512/2,048 B, init medians 9.014/91.187/1,402.724 ms, state bytes re-derived from struct sizes, 1/16/256 MiB exactly). However all three trials per size query the same three indices, only 4 queries per setup, so "36/36" covers 9 distinct records and the horizon is never exercised by the benchmark. "All nine native trials also reject an intentionally corrupted recovered record" is the harness flipping a byte of a correct record: a codec test, not a server-fault test. I ran the horizon myself: 221 and 1,242 correct distinct queries, no hint reused.
Fix: randomise indices per trial and add a horizon-length run to the benchmark.
Evidence: VERIFIED.
```
n=16384 horizon=1242 ...: 1242 correct distinct queries before refusal; hint tags used more than once: 0
```

**7. MEDIUM | reliability | R/invitations/pir/piano/client.go:149,179; R/invitations/pir/cmd/client/main.go:63-125**
There is no recovery from a lost response. `Pending` stays set, every later `Prepare` is refused, and the CLI `log.Fatal`s, so one dropped packet costs a full 256 MiB re-setup. Per-chunk backup exhaustion (39/57/72) also forces early re-setup depending on how targets cluster, which makes re-setup timing weakly target-dependent.
Fix: add an explicit abort that burns the hint and backup without revealing anything new, and schedule re-setup on a fixed public cadence.
Evidence: VERIFIED.
```
second Prepare after lost response: invalid client state or query horizon exhausted
```

**8. MEDIUM | reliability | R/README.md:16; R/admission/README.md:38-46; R/invitations/RESULTS.md:69-78**
The documented commands do not run as written in this checkout. `bun test` in admission gives 8 pass / 2 fail because playwright-core 1.61.1 in the sibling p2party.com pins Chromium revision 1228 while the cache holds 1248/1255; 16 of the 24 tests need a browser. Go is not on PATH and R/invitations/vendor does not exist, so the Go tests need the archive toolchain. Bun is now 1.4.4 (results measured on 1.3.14).
Fix: pin or document the browser revision and record a toolchain provisioning step.
Evidence: VERIFIED (run 1 `8 pass 2 fail 140 expect() calls`; with a scratch symlink to the cached build, `24 pass 0 fail 236 expect() calls`).

**9. MEDIUM | methodology | R/sybil/allocation-capacity.test.ts:109-111**
The test's `afterAll` rewrites R/sybil/capacity-results.json in place on every run, so the "evidence" file is regenerated by whoever last ran the suite; the checked-in copy still names the old `p2party-js-privacy` worktree as source. I ran only a path-rewritten scratch copy (3 pass / 107 expects, matching the claim).
Fix: write to a timestamped runs/ directory and keep the historical file immutable.
Evidence: READ (plus scratch run).

**10. MEDIUM | methodology | R/experiment/synthetic-control.mjs; R/experiment/RESULTS.md:71**
The positive control injects a shared offset of +/-25 ms against 0.02 ms noise, so AUROC 1.000 shows only that the code path runs; it gives no minimum detectable effect. The docs admit a real browser positive control is absent, but do not say the experiment has essentially no power.
Fix: sweep the injected coupling down to the measured residual noise and report the detection threshold.
Evidence: READ (control-summary.json: 80/80, permuted 0.495).

**11. LOW | reliability | R/admission/server.ts:52-57; R/admission/auth.ts:84**
`WorkAdmission` is built without `windowMs` and relies on its default 4000 coinciding with the profile's 4,000 ms. The observer experiment already uses a 1,000 ms profile; under any non-default profile grants would silently cover the wrong windows.
Fix: derive from the profile and assert equality at startup.
Evidence: READ.

**12. LOW | security | R/admission/passkeys.ts:50-52,171; R/admission/server.ts:130**
32 paid grants x 4 register-options fill the 128 global pending ceremonies (about 33.5 M hashes, roughly 80 s of one tab), blocking all passkey registration and recovery in renewable 120 s periods. README:24 mentions only the "128 known credential IDs" variant. The 32-handler cap covers store routes too.
Fix: per-grant caps only, or evict oldest.
Evidence: READ.

**13. LOW | methodology | R/experiment/summarize.mjs:62; R/investigation-2026-09-08.md:28**
4.979 GB/client/hour is arithmetically right (2,124,560,582 B / (8 batches x 8 clients x 24 s) x 3600 / 1e9 = 4.97944) but it is a schedule constant, not an independent measurement: 99.86% is exactly 120 chunk GETs per client per 24 s at 276,249 B. Identical values for both variants are therefore guaranteed, and "includes initialization/catch-up" suggests inflation that is not there. Upload (about 0.627 GB/client/hour) is omitted; the 4 s default would be about 1.24 GB/h (derived, not measured).
Fix: label it as the steady-state full-scan rate and add upload.
Evidence: VERIFIED.

**14. LOW | overclaim | R/assessment.md:80-90; R/README.md:16; R/investigation-2026-09-08.md:3,9,17**
Internal checkpoints dated 18 Sep, 4 Oct and 20 Oct are all past (today is 26 Nov 2026) with no status recorded; FOSDEM dates and CFP are unverifiable offline. The 594/598/618/1,637 suite counts were not re-run by me and the investigation still describes the abandoned worktree as current.
Fix: add a dated status line per checkpoint and mark suite counts as historical.
Evidence: READ.

**15. LOW | methodology | R/experiment/classify.mjs:14 and whole file**
The repo's classify.mjs (sha256 69509149...) is not the frozen classifier that produced the reports (3571d5cf...); the diff is only the added `assertResearchOutput` import and call. The empty-vector fallback returns 0, which is the best possible negative-MAD score; it was never triggered (min shared groups 271 / 266) and RESULTS.md:69 says so.
Fix: record both hashes in the README and throw on empty vectors.
Evidence: VERIFIED (diff, recount).

## Test numbers actually observed

| Suite | Result | Note |
| --- | --- | --- |
| Admission `bun test` as documented | 8 pass / 2 fail / 140 expects, 10 tests run | Chromium revision missing; integration.test.ts and the passkeys `beforeAll` cannot launch |
| Admission with scratch `PLAYWRIGHT_BROWSERS_PATH` symlink to cached build 1248 | 24 pass / 0 fail / 236 expects | matches the claim |
| Invitations `node --test` codec + update model | 17 pass / 0 fail | matches the claim |
| Piano Go tests (scratch copy, archived Go 1.27.1) | 2 pass | `TestAESMMOEquivalent`, `TestActualRecordsAndRepeatedQueries` |
| Admission `tsc --noEmit` | no diagnostics | |
| Sybil capacity test (scratch copy) | 3 pass / 107 expects | not run in place because it overwrites its results file |

Not run: experiment/run.mjs, PIR run.mjs and controls, admission/benchmark.ts, anonymous-spike/spike.ts, carrier-privacy.test.ts, one-store-e2e.mjs, and the 618 / 1,637-test SDK suites. These need browsers, built binaries or fixtures and write into the repo.

## Remaining work the corpus itself states

- Real browser/store positive control and a stronger attacker on separate machines: R/experiment/RESULTS.md, R/experiment/README.md, R/investigation-2026-09-08.md
- Diagnosis of the two post-DTLS session stalls; repairs "not ready for a release claim": R/experiment/RESULTS.md, R/investigation-2026-09-08.md, R/session-fix.md
- Anonymous coupon integration, mode exclusivity, key distribution, fixed-schedule client adapter: R/admission/README.md, R/admission/anonymous-design-review.md, R/research-design/sybil-resistance.md
- Multi-process allocation coordination; mobile/GPU/WAN/battery PoW calibration; cross-device passkey recovery: R/admission/README.md, R/admission/RESULTS.md
- Sybil tests with 1/10/100 identities, replay, sharing and server-made cover: R/research-design/sybil-resistance.md
- Browser PIR, incremental updates, authenticated retrieval against a malicious store, failure-independent behaviour, the amortisation regime: R/invitations/RESULTS.md, R/invitations/README.md, R/research-design/sublinear-invitations.md
- Sparse-update timed comparison ("no measured sparse-update performance results yet"): R/invitations/updates/README.md
- 8 KiB cell bandwidth codec, design only: R/investigation-2026-09-08.md, R/research-design/bandwidth-options.md
- Forward secrecy against later capability compromise: R/research-design/forward-secrecy-boundary.md, R/privacy-diagnostics.md
- Witness-timing mitigation and targeted browser attacker: R/privacy-diagnostics.md
- Active-fault, browser-lifecycle, WAN/device experiments and the dated checkpoints: R/assessment.md

## Checked and found sound

- PoW mechanics: input is domain string || SHA-256(challenge) || 8-byte nonce; challenge is server-issued, HMAC-authenticated, bound to SHA-256(token), policy and epoch, expires in 30 s; replay is harmless (idempotent per binding, and challenge expiry always precedes grant expiry); client work is bounded (24 bits, 15 s, nonce < 2^32).
- WebAuthn: delegated to @simplewebauthn/server 14.0.1 with correct parameters; I read the library's checks for challenge, origin, rpIdHash, UP, UV, signature over authenticatorData || SHA-256(clientDataJSON), counter and algorithm list (-7, -257). Challenges are single-use and claimed atomically; attestation is "none" and stated as such.
- Quota atomicity: store mutation queue plus single-statement window upsert; SQLite transactions for grant creation and passkey login; restart covered by tests. The single-process assumption is stated.
- POPRF library derivations match RFC 9497 (tweaked key, mandatory DLEQ, info in finalize) by reading; RFC test vectors not run.
- PIR is the pinned upstream Piano (wuwuz/Piano-PIR-new @ f7107cf) with a local Go adapter; the vendored util differs only by `DBEntrySize 8 -> 1024` and moved asm declarations (diffed). Source hashes in run metadata match current files. No hint is reused; repeat targets send dummy queries.
- Observer pipeline: no train/test leakage (whole batches split), labels opened after feature extraction, AUROC computed correctly, table arithmetic (197, 455, 267/250/384/391) correct, repo summaries byte-identical to the archive. Request counts carry no partner signal in steady windows (0/64 partner and 0/384 non-partner shared deviations in windows 2-22). Adjacent seeds did not correlate pairings (5/32 shared vs 4.57 by chance); both seeds happen to give the same condition order (a 1/70 coincidence, confirmed by regenerating the PRNG).
- Merkle update amplification (all n records change) is exercised by a passing test at small n.

## Not examined

R/research-design/ bandwidth-options.md, ondemos-literature.md, secret-voting-invitations.md (others skimmed only); R/carrier-privacy.test.ts; R/one-store-e2e.mjs; R/invitations/updates/run.mjs; the "72/72" browser-control recoveries beyond reading the harness and one results row; desync-audit logs; relocation-manifest.json; the SDK suite counts; FOSDEM dates; main SDK source beyond the store-core allocate path.