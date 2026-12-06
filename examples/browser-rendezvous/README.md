# Browser blind rendezvous trial

Two ephemeral peers given the same random capability discover one another through two separately keyed stores inside one tab. The clients run the prototype’s ordinary encrypted batches, identity checks and signed connection negotiation. The store transport passes real HTTP requests to the same handler the Bun store serves. Both peers must report matching channel and edge identifiers, opposite roles and reciprocal certificate fingerprints. The result contains elapsed times, request counts and aggregate HTTP body bytes. Leaving or cancelling ends the trial.

The standard browser experiment stops after verified discovery. It makes no external store requests, opens no room and measures neither wide-area privacy nor chat delivery. The two-browser harness exercises the subsequent WebRTC data channel. [Try it on p2party.com](https://p2party.com/blind-chat/demo/) · [Two-browser experiment](../../docs/e2e/blind-two-store/README.md) · [Design and limitations](../../docs/blind-rendezvous-two-store-prototype.md)

## Chat with another person using your stores

The operator-hosted pilot uses the same compact store, fixed batches and cryptographic checks as participant-provided stores. A funded seat supplies a distinct short-lived HTTP bearer for each exact store origin. Browser requests omit cookies and reject redirects. The admission token is separate from the invitation secret and the ledger signing key.

Compact stores advertise whole-window reads on their public descriptor. For the hosted profile, each browser reads one checkpoint and all five chunks from each store in one GET per window. It verifies the original signed records, their order, the Merkle root and the custody evidence. The fixed scan still reads 141,296 carrier bytes per store every 500 ms. Stores without the transport extension use the individual routes. An incomplete or malformed packed response yields no usable window.

For participant-provided stores, choose **Create a room → Try blind chat**. Enter the two operators’ HTTPS store addresses and create an invitation. The browser reads each signed public descriptor, checks the store identities and discovers their shared compact schedule. Send the private link to one person. The guest opens it directly and both choose **Connect to peer**. The guest only needs the link. Opening it does not contact the stores. The invitation secret stays in the URL fragment. Each browser verifies two distinct signed store identities, the live WebRTC certificate and the protocol-v4 session before enabling the composer. Once the introduction minute ends, the browser stops scanning and releases any pending store requests. An authenticated pair can keep chatting directly while both tabs and their WebRTC connection stay open. Reconnecting after the hosted tickets expire requires a fresh invitation. Use a network that permits a direct WebRTC connection. Each store and the STUN service can see the visitor’s IP, and the peer can learn it through WebRTC. [Open blind chat on p2party.com](https://p2party.com/blind-chat/)

The first browser repeats its original signed introduction when it sees the second browser arrive. A guest who opened the link later can then verify the same pair of introductions. This uses a scheduled padded publication and creates no extra store request. The browser checks both SHA-256 fingerprints against live certificate statistics or, where available, the configured local certificate and the peer’s leaf certificate on the connected DTLS transport. A disagreement closes the connection. In local two-browser tests Chromium, Firefox and WebKit each exchanged encrypted messages after staggered starts. [W3C, WebRTC 1.0, DTLS transport](https://www.w3.org/TR/webrtc/#dom-rtcdtlstransport-getremotecertificates) · [W3C, Identifiers for WebRTC’s Statistics API, transport certificate references](https://www.w3.org/TR/webrtc-stats/#dom-rtctransportstats-remotecertificateid)

### What happens if a guest arrives late or their clock differs?

Hosted discovery can use the time remaining on the existing booking. Both browsers keep their original signed introductions and can meet when the guest arrives. Once they find each other, separate deadlines cover verification and opening a direct connection.

Each hosted store includes its current Unix time in milliseconds in the `X-P2Party-Server-Time-Ms` header of its public descriptor response. The gateway exposes this header through CORS. The browser records when it sent each GET and when the reply arrived, then uses the overlap of the two time ranges to choose the same scheduled windows as its peer. When a wide range includes the device clock, it keeps device time. Two incompatible samples stop discovery. The descriptor and route signatures and their validity on the device clock still have to pass. The timing samples add no requests.

In a loopback experiment with two Chromium profiles and two signed stores on the 500 ms schedule, a guest clock two seconds ahead reproduced a failure before WebRTC started. So did a guest starting 19 seconds after its host. With the changes above, the late guest authenticated 22.5 seconds after the host started. Three additional trials added 90–140 ms round trips to both store paths, including unequal upload and download delays, and advanced the guest clock by two or five seconds. Both browsers authenticated in 3.2–3.9 seconds. These timings describe simulated delay on a single machine. Carrier mobile networks, loss and restrictive NATs require separate testing. [Clock and interval tests](../../packages/rendezvous/tests/browserStoreClock.test.ts) · [Descriptor expiry tests](../../packages/rendezvous/tests/storeClient.test.ts)

Each operator runs a separate store with its own key and SQLite database. Start from the SDK checkout with dependencies installed and its pinned WebAssembly module built. [Build the SDK from source](../../CONTRIBUTING.md#building-from-source) Set the same delivery profile and interval at both stores. Give the operator’s HTTPS reverse proxy a private route to the loopback listener. Preserve the request path and return the store’s CORS headers. Apply the deployment’s access and egress limits at the proxy. The page supports stores that accept participants without a browser bearer token, including HTTPS origins reachable through a private network. The outgoing store requests omit cookies.

```sh
export P2PARTY_STORE_PROTOTYPE=1 P2PARTY_STORE_OPEN_ALLOCATION=1
export P2PARTY_STORE_PUBLIC_ORIGIN=https://store.example
export P2PARTY_STORE_DELIVERY_PROFILE=experimental-compact-v1
export P2PARTY_STORE_WINDOW_MS=1000 P2PARTY_STORE_PORT=5910
export P2PARTY_STORE_DB=/path/to/private/store.sqlite
export P2PARTY_STORE_KEY_FILE=/path/to/private/store.key
bun run store:prototype
```

The example origin and private directory are operator settings. Each store binds to loopback and signs its HTTPS origin. Give fresh compact stores distinct keys and databases. An existing database remains tied to its key, origin and signed profile. Public chat uses `experimental-compact-v1`. Operators share only their HTTPS origins. The older schedules remain available in the research harness to reproduce published measurements. Compact scans cost about **17 MB per connected minute at 1,000 ms**, 34 MB at 500 ms, 85 MB at 200 ms, or 117 MB at 145 ms per browser across both stores. HTTP, checkpoints, uploads and retries add traffic. The original profile costs 166 MB per minute at 1,000 ms. [Timing study and failure cases](compact-profile.md) · [Store installation and retention](../../docs/blind-rendezvous-two-store-prototype.md)

Build the browser modules with the repository’s pinned Bun. The command writes two files. `trial.mjs` holds what a participant's page needs to reach real stores. `localTrial.mjs` beside it runs both stores inside the page and is the only module that contains store server code. Supply the matching SDK WASM to its `runBrowserTrial(wasm, signal, progress)`. Both modules export `trialRoomPolicy`, the same immutable policy the pair driver uses.

```sh
bash examples/browser-rendezvous/build.sh /tmp/p2party-discovery/trial.mjs
```

## Which algorithms protect the introduction?

Suite 1 uses the existing WASM-backed MLKEM768-X25519 module in HPKE pre-shared-key mode to protect the pair bootstrap. Each established room session also combines X25519 with ML-KEM. Ed25519 authenticates peer identities and signs the private group’s membership changes. A wallet spending key authorizes ledger transfers and stays separate from a contact identity. [Pair suite registry](../../packages/rendezvous/src/pairBootstrapSuite.ts) · [Bootstrap implementation](../../packages/rendezvous/src/pairCrypto.ts) · [CFRG, _Concrete Hybrid PQ/T Key Encapsulation Mechanisms_, draft 04](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04)

On 2 December 2026 the SDK passed its hybrid and HPKE tests. The native libsodium 1.0.22 X-Wing API independently matched all ten pinned vectors for public key, ciphertext and shared secret. The draft identifier matters when comparing implementations. Two constructions can contain the same primitives and still produce different keys. [SDK vectors](../../packages/crypto/tests/hybridKem.test.ts) · [HPKE transcript and PSK tests](../../packages/crypto/tests/hpke.test.ts)

### Native comparison with a code-based KEM

We built liboqs 0.16.0 on an Apple M2 Max using Apple Clang 21, the Release configuration and its default runtime CPU dispatch, with OpenSSL disabled. Both KEMs completed a key-agreement round trip. Each timing below is the mean over a separate three-second interval. The columns count the public key and ciphertext of the KEM alone. Browser authentication, padded store transfers and network latency are separate costs. [Pinned liboqs release](https://github.com/open-quantum-safe/liboqs/tree/5a1a854b0dc9f2141bdc771c555ee60c37950183) · [HQC parameters and implementation](https://openquantumsafe.org/liboqs/algorithms/kem/hqc.html)

| KEM | Public key | Ciphertext | Key generation | Encapsulation | Decapsulation |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-768 | 1,184 B | 1,088 B | 18.2 µs | 16.6 µs | 19.4 µs |
| HQC-3 | 4,514 B | 8,978 B | 2,237 µs | 4,499 µs | 6,857 µs |

From the tagged liboqs source, run the following commands to repeat the native trial.

```sh
cmake -S . -B build -GNinja -DCMAKE_BUILD_TYPE=Release -DOQS_USE_OPENSSL=OFF '-DOQS_MINIMAL_BUILD=KEM_hqc_3;KEM_ml_kem_768'
cmake --build build --target test_kem speed_kem
build/tests/test_kem ML-KEM-768
build/tests/test_kem HQC-3
build/tests/speed_kem -i -d 3 ML-KEM-768
build/tests/speed_kem -i -d 3 HQC-3
```

HQC uses structured code decoding and provides an independent assumption for key agreement. To offer it in rooms, a new signed suite must specify its combiner and how its larger messages fit the padded flights. Both browsers must authenticate the same suite and reject downgrade. Contact authentication needs its own migration. RFC 10073 specifies a composite ML-DSA-65/Ed25519 signature for X.509, a candidate for evaluating a new version of contact identity with separate chat keys. [NIST, _HQC Selection_, March 2025](https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection) · [NIST SP 800-227, §4.6 (2025)](https://csrc.nist.gov/pubs/sp/800/227/final) · [M. Ounsworth et al., RFC 10073 (2026)](https://www.rfc-editor.org/rfc/rfc10073.html)

## What the browser spent on discovery

The current compact fast trial completed in 631–706 ms and transferred 3.85–3.93 MB across both in-tab peers. The older schedules below provide the historical comparisons. [Compact profile and real two-peer timings](compact-profile.md)

The later 115 ms experiment reached a median **693.5 ms** for the in-tab handoff. Two networked browser contexts and durable stores missed deadlines at the shorter intervals. [Stage timings, traffic and failure cases](fast-handoff.md)

On 30 November 2026, six matched pairs ran on a single M2 Max in foreground Chromium. Each fresh context loaded the same bundle and WASM before timing began. Two clients and two separately keyed local store handlers followed the complete signed discovery path. We alternated the order of the profiles and started at 10%, 40% and 75% of each window twice. The reference selected the original four-second schedule. The public browser lab selected the later identity slot and a two-second schedule.

| Time from starting the trial, median           | Four seconds | Two seconds |
| ---------------------------------------------- | -----------: | ----------: |
| First peer publishes its presence              |      30.5 ms |     31.5 ms |
| First peer verifies the other identity         |     11.052 s |     5.548 s |
| Both peers verify the same handoff             |     23.069 s |    11.565 s |
| Completed requests through handoff, both peers |          348 |         348 |
| Request bodies sent by both peers              |      3.85 MB |     3.85 MB |
| Response bodies received by both peers         |     33.20 MB |    33.20 MB |

The same amount of data moved in about half the time. Over the duration of the trial, the median aggregate body rate rose from 1.61 to 3.20 MB/s. The counters cover introductions, scans, padding and signatures between the clients and the local stores. Downloading the page and WASM, HTTP headers, TLS and data-channel traffic fall outside these figures. Independent descriptor requests start together. Each store still supplies a signed descriptor that the client checks before use.

To reproduce with the SDK’s pinned Bun, a local Chromium installation and Playwright, build the browser module as above and run:

```sh
node examples/browser-rendezvous/measure.mjs /tmp/p2party-discovery/localTrial.mjs packages/crypto/src/libcrypto.wasm
```

If Playwright is installed in the website checkout, set `P2PARTY_PLAYWRIGHT` to the absolute path of its `node_modules/playwright/index.mjs`. The runner prints one JSON record per verified handoff. [Raw trial records](timing-2026-11-30.jsonl)

A separate run used two Chromium contexts, two HTTP store processes, SQLite and a real WebRTC data channel with the two-second schedule. Both peers recovered the exact 140,005-byte and 9,005-byte messages in every scenario. We exercised two reachable stores, one store closing after presence, one withholding its publications and one reachable by only one of the peers. Every scenario verified delivery in about 11.6 s. The local harness enables host ICE candidates on loopback. Its measurements cover one machine. [Per-peer exchange times and missed slots](browser-exchanges-2026-11-30.jsonl) · [Two-browser harness and assumptions](../../docs/e2e/blind-two-store/README.md)

## Membership beyond the first peer

The prototype can retain its latest signed room scan with `trackRoomRoster`. The client can project eligible contacts and selected neighbours from `driver.roomRosterSnapshot()` using the existing SDK policy. A stale scan yields `null`. Three local browser contexts each verified the other two contact identities. A fourth context on the same stores with a different invitation recognized none. The hosted chat still reserves one host and one guest and opens one authenticated channel. [Three-browser experiment and reproduction](../../docs/e2e/blind-two-store/README.md#three-members-discovering-one-another)

## Earlier findings that shaped this experiment

- The July secure-messaging survey and its second review trace the precedents for hybrid ratchets, cover cells and browser channel binding. The September two-store review compares private writes, full scans, private retrieval and replicated stores under different operator assumptions. [Secure-messaging prior art](../../docs/paper-prior-art-and-related-work.md) · [Rendezvous literature and reviewed sources](../../docs/rendezvous-prior-art-delta-2026-09.md)
- The September timing work found full-window decoding on the **store** was dominating reads. Serving precomputed finalized responses made shorter windows possible. Starting each run at a different phase showed why consecutive runs at the same offset can overstate precision. The two-browser message-delivery tests also include failed trials at aggressive settings. [Original scan attribution](../../docs/rendezvous-latency-2026-09/angle-scan-cost.md) · [Phase sweep, corrections and failure cases](../../docs/rendezvous-latency-2026-09/stage-1-fixround-report.md)
- The November four-second experiment exchanged actual WebRTC messages in **24** two-browser trials. With 800 ms of added chunk delay the later identity slot saved about eight seconds. With ordinary local reads both schedules completed in the same window. Shortening the window drives the healthy one-tab result above. [Role schedule, phase matrix and raw two-browser measurements](../../docs/rendezvous-latency-2026-09/slot-order-study.md)
- Before enabling blind discovery for rooms, test the cover rate on cellular links, suspended tabs and independently operated stores. The large transport batch dominates reads. Reducing it requires testing every supported ICE description, fragmentation or explicit oversized-offer failure, and the choice of routing policy. The trial uses fresh random capabilities. Production invitations also need an admission design for name-and-PIN rooms and evidence about what a store can link by address and timing. [Size-class study](../../docs/rendezvous-latency-2026-09/angle-shrink-class-1.md) · [Admission, disclosure and proposed measurements](../../docs/rendezvous-latency-2026-09/optimization-plan.md)

### Late offers on wide-area links

At the hosted 500 ms interval, the small control slot falls 35 ms before the window closes. In a public trace an initiator tried its signed offer 128 times across two stores. Each attempt reached the same late slot. Neither browser got far enough to open the direct connection.

After a store signs a `window-finalized` refusal, the browser queues the same outstanding frame for that store’s earlier replication slot, if its signed schedule has one. Each physical request keeps its scheduled time and size. Receiving a frame requires the original verification and custody checks. The retry changes the time of delivery inside the fixed stream of cover traffic.

With 42 ms added in each direction at a local HTTPS gateway, both Chromium profiles received messages 6.94 seconds after the second person joined. They used a shared 500 ms schedule. A Firefox host and WebKit guest using the hosted stores completed the exchange in 4.98 seconds in one run from one machine. Reproduce the delayed case from the website checkout with a built preview and `P2PARTY_SDK_CHECKOUT` pointing to this checkout. Run `BLIND_STORE_RTT_MS=84 BLIND_JOIN_DELAY_MS=5000 node e2e/blind-peer-chat.mjs`. [Browser regression](https://github.com/p2party/p2party.com/blob/master/e2e/blind-peer-chat.mjs) · [Carrier schedule and measurements](compact-profile.md)
