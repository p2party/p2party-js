## Server + site audit: p2party-server 0.1.4 and p2party.com (independent read)

No critical findings. Two high-severity availability problems in server admission, both reproduced against the real modules. Authorization of every message type held up. Most of the rest is privacy retention and policy text that the deployment does not match.

All paths below are relative to `../` (`p2party-server/`, `p2party.com/`, `p2party-js/`). Nothing inside the repos was modified. No database, external host or port was touched. I ran four scratch probes with in-memory fakes; the repos' own test suites were not run.

### (a) What the server knows

| Datum | Where stored / logged | Retention |
|---|---|---|
| Ed25519 identity public key | `Peer.publicKey`, `p2party-server/prisma/schema.prisma:31`; written at `src/utils/peerIdentity.ts:52-56` | Permanent; no job deletes identities (`src/utils/roomRetention.ts:5`) |
| Stable peer id (hash of the key) | `Peer.id`; `src/utils/peerIdentity.ts:8-20` | Permanent |
| Identity first seen / last seen | `Peer.createdAt`, `Peer.updatedAt` (bumped on authenticate, claim, release), `Peer.lastPing` (set at authentication only) | Permanent |
| Which process holds the socket (online flag) | `Peer.serverId`, `schema.prisma:35` | Cleared on clean close; stale after an unclean exit |
| Room capability (raw, 64 hex) | Received in every `room` / `leaveRoom` frame (`src/utils/handleMessage.ts:82,107`); never stored or logged | In memory only |
| Room identifier | `Room.identifier` = SHA-512 of the capability hex (`schema.prisma:47`, `src/utils/roomIdentifier.ts`) | While the room has any member; empty rooms pruned after 24 h |
| Room created / last joined | `Room.createdAt`, `Room.updatedAt` (bumped on every join or rejoin, `src/utils/handleRoom.ts:77-100`) | Same as the room |
| Peer-to-room membership (social graph) | Implicit `PeerRooms` join table; removed only by `leaveRoom` | Permanent otherwise; survives disconnect and client purge |
| Roster given to members | Every member's id and public key, offline ones included (`src/utils/handlePeers.ts:122-145`) | Disclosed to any holder of the capability |
| SDP / ICE frames | In transit; `PendingSignal.payload` when the target is not local (`src/pubsub.ts:223-229`) | Deleted on delivery; indefinite after an unclean exit (finding 4) |
| Client IP (signaling) | In-memory admission buckets, `src/utils/admission.ts:109-117`; Caddy access log masked to /24 and /48, `deploy/ansible/templates/Caddyfile.j2:46-49` | Memory about 60 s; Caddy 30 d in production |
| Public key in URL | `?publickey=` (`src/wsServer.ts:141-149`); Caddy access log deletes URI and headers (`Caddyfile.j2:43-44`) | Not in the access log; see finding 11 for the error log |
| User agent / Origin | Not stored by the app; deleted from the Caddy access log | Same caveat as above |
| Connect / disconnect timeline per peer id; peer-pair warnings | journald: `src/index.ts:23,31`, `src/utils/handlePeerAcceptsConnection.ts:50-55` | journald default (size cap); no retention configured in `deploy/ansible` |
| TURN use: client IP, username `<expiry>:<public key>`, byte counts | coturn file log, `deploy/ansible/templates/turnserver.conf.j2:53-55`; username built at `src/utils/socketAuth.ts:246` | 14 daily rotations (`deploy/ansible/playbooks/setup-coturn.yml:126-140`), unmasked |
| Health endpoint | status, protocol, version, per-process `serverId` (`src/wsServer.ts:126-136`) | Reveals nothing about users |

`p2party-server/logs/` holds earlier audit artifacts, not runtime logs.

### (b) Findings, ranked

**1. HIGH, security (availability), p2party-server: process-wide creation budgets plus a never-purged identity table let one cheap client lock out all new users.**
- **Where:** `src/utils/admission.ts:157-169`, `src/utils/peerIdentity.ts:42-48`, `src/utils/handleRoom.ts:63-69`, `src/utils/roomRetention.ts:5`.
- **Scenario:** an attacker authenticates 120 throwaway keys at the start of each minute (two IPv4 addresses at the 60 upgrades/min limit). Every genuine first-time user that minute passes the signature check, hits "Identity admission capacity reached" and is bare-closed, then retries and loses again. After about 14 hours the 100000-row cap is reached; nothing deletes identities, so new users are refused until someone edits the database. Ten identities exhaust the global 600 new-memberships/min in the same way.
- **Fix:** charge creation to the source (per-IP or per-prefix sub-budgets under the global ceiling), and add identity retention (no memberships and not seen for N days).
- **Evidence:** VERIFIED for the budget exhaustion, with `admission-probe.ts` against the real `admission.ts`; the permanent 100000 cap and missing purge are READ:
  ```
  "A_globalIdentityBudget": {"attackerAdmitted":120,"victimSameMinute":false,
    "victimNextWindowAfterAttackerRespends":false,"minutesToFillPersistentCap":833.3}
  "D_globalMembershipBudget": {"attackerAdmitted":600,
    "identitiesNeededAt60RoomMutationsPerMinute":10,"victimJoinSameMinute":false}
  ```

**2. HIGH, security (availability), p2party-server: per-IP limits key on the exact IPv6 address.**
- **Where:** `src/utils/admission.ts:109-117,175-188`; `src/wsServer.ts:65-68,151-161`. Signaling has an AAAA record and 443 is open to `::/0`.
- **Scenario:** one host with a /64 holds all 2048 global slots (64 addresses at 32 sockets each). Unauthenticated sockets last 15 s, so a steady trickle of fresh addresses keeps it full and everyone else gets 429. Alternatively, 10000 one-shot upgrades fill the tracking table and new addresses are refused for up to 60 s, repeatably.
- **Fix:** bucket IPv6 by /64 (or /56), and reserve part of the global slot pool for authenticated sockets.
- **Evidence:** VERIFIED, same probe:
  ```
  "B_ipv6": {"distinctBucketsForThreeAddressesInOneSlash64":3,"addressesUsedFromOneSlash64":64,
    "socketsHeldByOneSlash64":2048,"globalCap":2048,"victimIpv4Admitted":false}
  "C_trackedTable": {"oneShotUpgradeAttemptsFromOneSlash64":10000,"victimAdmittedImmediately":false,
    "victimAdmittedAfter30s":false,"victimAdmittedAfter60s":true}
  ```

**3. MEDIUM, security, p2party-server and deploy: the TURN relay budget can be taken by one throwaway identity.**
- **Where:** `src/utils/socketAuth.ts:246`, `src/utils/handleRoom.ts:117-120`, `deploy/ansible/templates/turnserver.conf.j2:45-50`.
- **Scenario:** the username embeds the expiry second and credentials are minted on every join or rejoin (60 per minute per identity). `user-quota 12` is per username, so it limits nothing. Ten allocations at `max-bps 3000000` consume the whole `bps-capacity 30000000`, which the config's own comment acknowledges. One free identity can deny relay to every user behind a restrictive NAT, or use the relay as a roughly 240 Mbit/s anonymised UDP source toward any public IP.
- **Fix:** make the username stable per identity over the credential lifetime and cap issuance per identity; set per-allocation bps so quota times bps sits well below capacity.
- **Evidence:** READ (config arithmetic; coturn not run).

**4. MEDIUM, privacy and reliability, p2party-server: after an unclean exit, signaling frames are stored in Postgres indefinitely.**
- **Where:** `src/pubsub.ts:162-177,216-229`.
- **Scenario:** after SIGKILL, OOM or a crash, peers that have not reconnected keep `serverId` set to the dead process. `sendToPeer` then stores each frame for them (introductions, SDP, ICE with IP addresses) addressed to the dead id and reports success. The startup sweep treats any id still claimed by a peer row as live, so the rows are never deleted, even by a later clean shutdown.
- **Contradicts:** `p2party-server/README.md:518-521` and `p2party.com/src/pages/privacy.tsx:110-112,276-279`.
- **Fix:** in single-worker mode, clear every foreign `Peer.serverId` at startup (or keep a server heartbeat table), and add an unconditional age-based delete on `PendingSignal`.
- **Evidence:** VERIFIED with `orphan-signal.probe.test.ts` (real `pubsub.ts`, in-memory fakes for `pg` and Prisma):
  ```
  "weekOldRowSurvivedStartupSweep": true, "sendToPeerReturned": [true,true,true,true,true],
  "rowsNowStored": 6, "rowsAddressedToDeadServer": 6, "rowsThisProcessWillEverDrain": 0
  after a CLEAN shutdown of the new process, rows still stored: 6
  ```

**5. MEDIUM, privacy, server + SDK + site: membership never expires, and "Purge all data" / "Purge identity" never unlink it.**
- **Where:** `p2party-server/src/utils/roomRetention.ts:5-15`, `src/utils/handlePeers.ts:122-145`; `p2party-js/src/index.ts:1508-1546,1568-1578,1799-1818` (`leaveRoom` is sent only by `purgeRoom`, line 1782); `p2party.com/src/protocol/purgeOutcome.ts:135-138`.
- **Scenario:** a user purges everything. The key is destroyed without `leaveRoom`, so the server keeps the identity and every room link forever. Any later holder of the capability receives that public key in the roster, and the user can no longer authenticate to remove it. Closing a tab likewise never removes membership.
- **Fix:** send `leaveRoom` for each active room before deleting the key, add a server-side TTL on memberships and identities not seen for N days, and state the residue in the purge result text.
- **Evidence:** READ.

**6. MEDIUM, privacy, p2party-server and deploy: the TURN username is the long-term identity key, sent in clear and logged with the client IP.**
- **Where:** `src/utils/socketAuth.ts:246`; `deploy/ansible/templates/signaling.env.j2:26` (hands out `turn:<host>:3478` beside `turns:443`); `turnserver.conf.j2:8,53-55`; `deploy/terraform/p2party_coturn.tf:94-107`.
- **Scenario:** on UDP 3478 the USERNAME attribute is cleartext, so any on-path observer links the user's IP to a stable identity across networks and rooms. The coturn log keeps the same pairing for about two weeks.
- **Fix:** issue an opaque username (`expiry:HMAC(key, identity)`), drop or document the plaintext URL, and disable or minimise the coturn file log.
- **Evidence:** READ.

**7. MEDIUM, security, site delivery: the app's JavaScript appears to reach users over an unauthenticated origin hop, and plain HTTP was still served.**
- **Where:** `p2party-server/deploy/terraform/p2party_frontend_headers.tf:56` (header rule for host `p2party.com` only; no zone TLS settings anywhere in the Terraform); `p2party.com/index.html` (no meta CSP); `p2party-js/src/cryptography/wasmLoader.ts:22-25,97-99`.
- **Recorded evidence, dated 2026-09-09:** `p2party-server/logs/deployment-check-2026-09-09/findings-review/assessment.md` and `cloudflare-summary.json`; `p2party.com/logs/cloudflare-findings-2026-09-09/assessment.md`. These show apex, www, cdn and dev as Cloudflare-proxied CNAMEs to S3 website endpoints (HTTP only), apex answering 200 over plain HTTP with no redirect, www redirecting to `http://`, TLS 1.0/1.1 accepted, and no CSP or HSTS on www, cdn or dev.
- **Scenario:** only the WASM is SRI-pinned, and the pin lives inside the unpinned JS. A first visit to an `http://p2party.com/r#…` link can be script-injected on path and the capability and identity read. The CSP's `connect-src 'self' https: wss:` would not stop exfiltration.
- **Fix:** enable Always Use HTTPS and minimum TLS 1.2 in Terraform, move to an HTTPS-capable origin with Full (strict), fix the www redirect, and apply the header rule to every host that serves the app.
- **Evidence:** READ. The live state was not re-checked (external requests were out of bounds); no tracked commit after 2026-09-09 addresses it.

**8. MEDIUM, doc-overclaim, p2party.com privacy policy and server README.** Evidence: READ.

| Claim | Where | What the deployment does |
|---|---|---|
| STUN "configure it to keep no logs"; relay "keep no traffic logs" | `src/pages/privacy.tsx:138-139,152-153` | coturn file log enabled (`turnserver.conf.j2:53-55`), rotated 14 days |
| "signaling and TURN servers … accept only TLS-protected connections" | `privacy.tsx:377-378` | Plain TURN on 3478 is listening, firewalled open, and advertised to clients |
| "logs are IP-anonymised (last octet masked) and retained for no more than 30 days" | `privacy.tsx:443-444` | True for the Caddy access log only; coturn log is unmasked; journald has no retention set |
| "All servers … Hetzner … We do not transfer personal data outside the EU/EEA" | `privacy.tsx:263-266` | The site is delivered through Cloudflare with an AWS S3 origin, which see every visitor's IP; neither is mentioned |
| Routing rows "deleted as soon as delivered" / startup sweep removes orphans | `privacy.tsx:110-112`; `p2party-server/README.md:518-521` | See finding 4 |
| "every room … deleted" | `p2party.com/src/protocol/purgeOutcome.ts:136` | See findings 5 and 9 |

`p2party-server/README.md:327` also cites stale line numbers for `src/wsServer.ts`. Fix: change the deployment to match, or reword and list Cloudflare and AWS as processors.

**9. MEDIUM, privacy, site + SDK: room capabilities remain in localStorage after any purge.**
- **Where:** `p2party.com/src/hooks/useConnectDialog.tsx:18-33`; `p2party-js/src/middleware/roomListenerMiddleware.ts:377-382`. No purge path removes them.
- **Scenario:** the keys are `alertIsOpenInRoom<hex>`, `pressedCancelButtonInRoom<hex>` and `<hex>-onlyConnectWithKnownPeers`, where the hex is the capability itself (`p2party-js/src/roomInvite.ts:129-131`). After "Purge all data", anyone with access to the profile can list every room opened and rejoin them; for a room without a PIN that is the whole invitation.
- **Fix:** key the flags by a hash of the capability and delete them in `purgeRoom` and `purge`.
- **Evidence:** READ. The invite probe printed the key name as `alertIsOpenInRoom` followed by the 64-hex capability.

**10. LOW-MEDIUM, reliability, p2party.com: any unknown query parameter still invalidates an invitation.**
- **Where:** `src/protocol/roomAccess.ts:129,323-331`; `src/protocol/universalLink.ts` passes the query through on native.
- **Fix:** ignore and strip unknown query keys; reject only the policy keys when they appear outside the fragment.
- **Evidence:** VERIFIED with `invite-probe.ts`:
  ```
  clean link                 -> valid
  ?utm_source=newsletter     -> invalid | Unsupported room invitation parameter: utm_source
  ?fbclid=IwAR0              -> invalid | Unsupported room invitation parameter: fbclid
  ?gclid=x                   -> invalid | Unsupported room invitation parameter: gclid
  ```

**11. LOW-MEDIUM, privacy, p2party-server logging: journald keeps a per-identity activity timeline with no retention.**
- **Where:** `src/index.ts:23,31`; `src/utils/handlePeerAcceptsConnection.ts:50-55`; `deploy/ansible/templates/p2party-signaling.service.j2:24-25`.
- **Scenario:** connect and disconnect times per stable peer id, plus "A -> B" pair warnings, are kept until journald's size cap.
- **Suspected addition:** the Caddy log filter covers only the access logger. Upstream failures (every restart produces 502s) would go to Caddy's default logger with unmasked IP, the URI including `?publickey=`, and headers.
- **Fix:** drop these log lines, set `MaxRetentionSec`, filter Caddy's default logger, and move the key out of the URL.
- **Evidence:** READ; the Caddy part is SUSPECTED (Caddy not run).

**12. LOW-MEDIUM, security and privacy, p2party.com Capacitor trees.** Evidence: READ; nothing was built.
- **Stale bundle:** `android/app/src/main/assets/public/vendor/` and `ios/App/App/public/vendor/` hold `p2party-0.14.3` and `p2party-0.14.4`, dated 28 Jul. A native build without a fresh sync ships that bundle.
- **Decrypted files exposed on iOS:** `ios/App/App/Info.plist:27-32` enables `LSSupportsOpeningDocumentsInPlace` and `UIFileSharingEnabled`, while `src/components/MessageItem/MessageDropdown.tsx:220-233` writes received attachments to `Directory.Data` under a peer-supplied filename. They would be visible in Files and backups (inferred from the manifest plus the write path) and are never purged.
- **No MIME allowlist on native:** the file goes straight to the OS opener; the web path has an allowlist at lines 119-137.
- **Other:** no CSP in the WebView; `android/app/src/main/res/xml/config.xml` has `<access origin="*"/>`.
- **Sound:** `allowBackup=false`; only INTERNET, RECORD_AUDIO and MODIFY_AUDIO_SETTINGS; deep link limited to `https://p2party.com/r`.
- **Fix:** write to cache with a sanitised name and delete after use, drop the two iOS keys, add a meta CSP for native, and fail the build on a vendor version mismatch.

**13. LOW, reliability, p2party-server: the per-room lock reuses the per-peer bound of 8.**
- **Where:** `src/utils/peerRoomMutationQueue.ts:1`, `src/utils/handleRoom.ts:74`.
- **Scenario:** after a restart, the ninth and later members rejoining one room at the same moment get a generic error. The SDK only logs error frames (`p2party-js/src/handlers/handleWebSocketMessage.ts:773-777`), so each waits out the 15 s room timeout before retrying.
- **Fix:** give room keys their own bound (at least `peersPerRoom`) or queue instead of rejecting, and echo `roomRequestId` in the error.
- **Evidence:** VERIFIED with `room-storm-probe.ts` (real `handleRoom.ts`, fake DB, all peers already members):
  ```
  peersRejoiningTogether 8   -> roomIdResponses 8, errorFrames 0
  peersRejoiningTogether 9   -> roomIdResponses 8, errorFrames 1  ("Too many pending room mutations for this peer")
  peersRejoiningTogether 128 -> roomIdResponses 8, errorFrames 120
  ```

**14. LOW, efficiency, server and site.** Evidence: READ; nothing measured.
- **Server:** every relayed candidate or description loads the whole membership plus two peer rows (`p2party-server/src/utils/findRoomPeers.ts:30-80`), so a full mesh in a 128-member room costs on the order of ten million row loads through a 10-connection pool. Fix: an existence query on the join table, or an in-memory membership cache.
- **Site:** no list virtualization. Each chunk-progress tick re-renders the whole message list (`p2party.com/src/pages/chat.tsx`), and each row does its own IndexedDB read on mount plus 400 ms polling (`src/components/MessageItem/index.tsx`). Fix: virtualize and select progress per row.

**15. LOW, security, p2party-server: authentication and close-code hardening.** Evidence: READ.
- **No domain separation:** the challenge signature covers the raw 32-byte nonce (`src/utils/handleChallenge.ts:93-97`; `p2party-js/src/handlers/handleChallenge.ts:27`). A third-party signaling server a user points their client at can relay the official server's challenge, log in there as the user, and get the real session evicted with permanent 1008. The client is also a 32-byte signing oracle.
- **Eviction before commit:** the predecessor socket is evicted with 1008 before persist and claim succeed (`src/utils/socketAuth.ts:277-296`).
- **Existence oracle:** `src/utils/findRoomPeers.ts:38-96` answers "non-existing room / receiving client" and terminates, versus a silent drop otherwise, so any authenticated peer can test whether a public key ever registered. The terminate can also lose the error frame.
- **Close-code contract:** a protocol-version mismatch is bare-closed and so retried forever (`src/utils/handleMessage.ts:166,375`); library error text is echoed at `handleChallenge.ts:112-118`; a raw error object is serialised at `src/utils/handlePeers.ts:223-229`.
- **Fix:** sign domain tag, server host and nonce together; evict only after the claim succeeds; drop uniformly; use 1003 for version mismatch.

### (c) Checked and found sound

- **Authorization:** every frame is bound to the socket's verified peer id (`handleMessage.ts:160-165`). Relays require both peers in the room and rebuild the sender fields. The roster requires membership. Evicting a session requires a valid signature. Unproved sockets cannot consume a victim's identity quota.
- **Input bounds:** 1 MiB transport and 512K-character frame limits, a per-socket queue of 64 frames / 2 MiB, and exact-key validation for room, leave, challenge and pong.
- **Proxy and logs:** `x-real-ip` is trusted only from loopback. The Caddy access log drops URI and headers and masks IPs. Signaling and TURN DNS records are not CDN-proxied.
- **Database:** no raw SQL beyond LISTEN/NOTIFY on a server-generated UUID. Postgres TLS is always verified. Postgres is reachable only from the private subnet.
- **TURN basics:** 1-hour HMAC credentials, the secret only in the environment, private ranges denied, no TCP relay, TLS 1.0/1.1 off.
- **Liveness and restart:** 10 s ping with 5 s pong timeout plus a 60 s idle timeout. A second tab replaces the first with 1008 by design. SIGTERM clears claims and the client reconnects on a jittered 1–30 s ladder.
- **Postgres outage:** the server refuses to start without Postgres. While running, new sockets get 1011 and existing sockets stay up.
- **Secrets:** none in tracked files of either repo. Dependency overrides pin transitive tooling packages only.
- **Site:** capability and policy are read only from the fragment. No analytics, error reporting, third-party script or service worker exists. Referrer policy is `no-referrer`. Opening an invite does not connect before the dialog is answered. PINs are in memory only. Chat text is rendered as text nodes. Links are http(s) only with `noopener,noreferrer`. The attachment allowlist excludes SVG and HTML. `libcrypto.wasm` is fetched same-origin with a build-pinned SHA-384.

Smaller observations not ranked:
- `connectionsPerIp: 32` and 60 upgrades per minute will throttle large carrier-NAT or campus populations behind one IPv4.
- The Prisma pool has no query timeout (`p2party-server/src/prismaClient.ts:38-41`).
- First-identity creation runs `count()` in a Serializable transaction, so simultaneous first-time users may abort each other (suspected, not run).
- `p2party.com/src/components/custom/Image.tsx`, `PDF.tsx` and `VideoPlayer.tsx` are unused and contain `window.open(blobUrl)` without the allowlist; delete them.

Local secret-bearing files (all gitignored; values not printed):
- `p2party-server/.env`: database URL and TURN secret.
- `p2party-server/deploy/.env`: vault password, Hetzner and Cloudflare API tokens.
- `p2party-server/deploy/terraform/terraform.tfvars`, `terraform.tfstate`, `terraform.tfstate.backup`, `tfplan`.
- `p2party-server/deploy/ansible/group_vars/all/vault.yml` (vault-encrypted) and `deploy/ansible/inventory/production.yml`.
- `p2party-server/logs/deployment-check-2026-09-09/*-private.*`.
- `p2party.com/.env`: S3 access key and secret.
- Pre-publication history containing the inventory survives locally under `refs/private-history/2026-09-09/*` in the server repo.

### Not examined

- Live production state (headers, TLS, DNS, database contents, actual coturn, Caddy and journald output).
- The repos' test suites and e2e (CI needs Postgres).
- Browser measurements of hydration, mobile behaviour or large-file memory.
- Native builds.
- `initial-setup.yml`, `install-postgres.yml`, `postgres-tls.yml` and the WireGuard playbook beyond greps.
- Line-by-line reads of the identity-backup, diagnostics and QR dialogs and `scripts/prerender.mjs`.
- SDK internals beyond what the client puts on the wire.

Scratch files are in `<scratch>/server-site-audit/`:
- `admission-probe.ts`
- `room-storm-probe.ts`
- `orphan-signal.probe.test.ts` (output in `orphan.out`)
- `invite-probe.ts` (output in `invite-probe.out`)