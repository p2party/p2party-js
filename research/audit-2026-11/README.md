# Audit 2026-11

This directory holds the findings register and the evidence from the audit of p2party compiled on 2026-11-26.

**Scope.** `p2party-js` 0.14.10 (including `research/fosdem-2027` and the blind-rendezvous prototype work that was uncommitted on master 1142905 during the audit; at compilation it had been checkpointed as 62661e0 on branch `fix/audit-2026-11`), `p2party-server` 0.1.4, `p2party.com` vendoring `p2party-0.14.10.tgz`, and the `@ondemos` library (`libdemos`, `core-js`).

**Method.** Five independent read-only audits: cryptographic core and session API, blind-rendezvous prototype, SDK transport, signaling server and website, research corpus. The controller re-verified the top findings and added the `@ondemos` rows, the live-site check in W-01 and the test-command row D-15.

**Contents.**
- `REGISTER.md`: one row per finding, stable IDs by area, a `Status` column to update as fixes land, then what was found sound and what research remains.
- `reports/`: the five reports, unedited (`crypto-core`, `blind-rendezvous`, `transport`, `server-site`, `research-corpus`).
- `repro/`: the auditors' scripts and small captured outputs, one folder per scratch folder.

**Evidence labels.** `RAN`: the auditor executed something that demonstrated it. `READ`: code reading only. `SUSPECTED`: inferred, not demonstrated. `+ctl`: re-verified independently by the controller.

**Running a repro script.** The scripts import the repositories by absolute path (`../...`, `<ondemos>/...`); on another machine, edit those paths. Run them with `bun` from the `p2party-js` root, for example `bun test ./research/audit-2026-11/repro/crypto-audit/session_replay.test.ts` or `bun ./research/audit-2026-11/repro/transport-audit/merkle-proof-cost.ts`. Always give test paths in the `./tests/...` form: `bun test tests/...` is a substring filter that also runs the snapshot copies under `docs/e2e/runs/` and reaches the production CDN (D-15). Exceptions:
- `repro/rendezvous-audit/audit-tests/*.test.ts` (and `auditWebrtc.test.ts` beside them) use relative imports; copy them into `tests/blindRendezvous/prototype/` of a scratch copy of `p2party-js`, not the repository. `patches/` holds the diffs used to build the revert copies.
- `repro/research-audit/go-audit/audit_test.go` goes next to `invitations/pir/piano/client.go` in a copy of the research tree; the auditor used the archived Go 1.27.1 toolchain.
- `repro/ondemos-check/check.cjs` runs with `node`. The `.py` scripts read the archive at `../research/fosdem-2027/experiment/runs`; run them with `python3 -I`.

Script to row, where the report does not say it: `crypto-audit/session_replay.test.ts` and `verify/session_replay_verify.test.ts` exercise C-01 and C-02, `wrap_bench.test.ts` C-03, `fetch_integrity.mjs` C-06 (from the file contents).

**Skipped from the scratch folders** (copies of repository source, toolchains, browser links or temporary state):
- `rendezvous-audit/copy/` (5.4 MB, 329 files; source copy, `node_modules` symlink). Its six auditor-written tests were taken out into `audit-tests/` (`auditWebrtc.test.ts` sits one level up).
- `rendezvous-audit/rev-carrierRuntime/` (5.2 MB), `rev-cow/` (4.1 MB), `rev-index/` (5.1 MB), `rev-storeClient/` (5.1 MB), `rev-webrtc/` (5.1 MB): revert copies; their only added files duplicate the audit tests.
- `rendezvous-audit/tmp/` (empty).
- `research-audit/go-run/` (283 MB, 6,670 files: Go cache, GOPATH, copy of the PIR sources). Its one added file, `piano/audit_test.go`, was taken out into `go-audit/`.
- `research-audit/powbench/` (8 KB: `entry.ts`, `run.ts`, the scratch Chromium PoW benchmark behind R-03).
- `research-audit/pw-browsers/` (two symlinks into the Playwright browser cache).
- `research-audit/tmp/` (172 KB) and `tmp2/` (264 KB): SQLite and Playwright temporary state.
- `research-audit/sybil/allocation-capacity.test.ts` (7.3 KB): a path-rewritten copy of the repository test; its output `capacity-results.json` is kept.

**Not tracked by git.** This directory is deliberately left untracked. It describes unfixed weaknesses of a live service, including ways to deny service to it. The maintainer decides when to publish it.
