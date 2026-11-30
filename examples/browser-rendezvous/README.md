# Browser blind rendezvous trial

Two ephemeral peers given the same random capability discover one another through two separately keyed stores inside one tab. The clients run the prototype’s ordinary encrypted batches, identity checks and signed connection negotiation. The store transport passes real HTTP requests to the same handler the Bun store serves. Both peers must report matching channel and edge identifiers, opposite roles and reciprocal certificate fingerprints. The result contains elapsed times, request counts and aggregate HTTP body bytes. Leaving or cancelling ends the trial.

The standard browser experiment stops after verified discovery. It makes no external store requests, opens no named room and measures neither wide-area privacy nor chat delivery. The two-browser harness exercises the subsequent WebRTC data channel. [Try it on p2party.com](https://p2party.com/session-lab/#blind-rendezvous) · [Two-browser experiment](../../docs/e2e/blind-two-store/README.md) · [Design and limitations](../../docs/blind-rendezvous-two-store-prototype.md)

Build the browser module with the repository’s pinned Bun. Supply the matching SDK WASM to `runBrowserTrial(wasm, signal, progress)`. Its `trialRoomPolicy` export describes the same immutable policy the pair driver uses.

```sh
bash examples/browser-rendezvous/build.sh /tmp/p2party-discovery.mjs
```

## What the browser spent on discovery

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
node examples/browser-rendezvous/measure.mjs /tmp/p2party-discovery.mjs src/cryptography/libcrypto.wasm
```

If Playwright is installed in the website checkout, set `P2PARTY_PLAYWRIGHT` to the absolute path of its `node_modules/playwright/index.mjs`. The runner prints one JSON record per verified handoff. [Raw trial records](timing-2026-11-30.jsonl)

A separate run used two Chromium contexts, two HTTP store processes, SQLite and a real WebRTC data channel with the two-second schedule. Both peers recovered the exact 140,005-byte and 9,005-byte messages in every scenario. We exercised two reachable stores, one store closing after presence, one withholding its publications and one reachable by only one of the peers. Every scenario verified delivery in about 11.6 s. The local harness enables host ICE candidates on loopback. Its measurements cover one machine. [Per-peer exchange times and missed slots](browser-exchanges-2026-11-30.jsonl) · [Two-browser harness and assumptions](../../docs/e2e/blind-two-store/README.md)

## Earlier findings that shaped this experiment

- The July secure-messaging survey and its second review trace the precedents for hybrid ratchets, cover cells and browser channel binding. The September two-store review compares private writes, full scans, private retrieval and replicated stores under different operator assumptions. [Secure-messaging prior art](../../docs/paper-prior-art-and-related-work.md) · [Rendezvous literature and reviewed sources](../../docs/rendezvous-prior-art-delta-2026-09.md)
- The September timing work found full-window decoding on the **store** was dominating reads. Serving precomputed finalized responses made shorter windows possible. Starting each run at a different phase showed why consecutive runs at the same offset can overstate precision. The two-browser message-delivery tests also include failed trials at aggressive settings. [Original scan attribution](../../docs/rendezvous-latency-2026-09/angle-scan-cost.md) · [Phase sweep, corrections and failure cases](../../docs/rendezvous-latency-2026-09/stage-1-fixround-report.md)
- The November four-second experiment exchanged actual WebRTC messages in **24** two-browser trials. With 800 ms of added chunk delay the later identity slot saved about eight seconds. With ordinary local reads both schedules completed in the same window. Shortening the window drives the healthy one-tab result above. [Role schedule, phase matrix and raw two-browser measurements](../../docs/rendezvous-latency-2026-09/slot-order-study.md)
- Before enabling blind discovery for named rooms, test the cover rate on cellular links, suspended tabs and independently operated stores. The large transport batch dominates reads. Reducing it requires testing every supported ICE description, fragmentation or explicit oversized-offer failure, and the choice of routing policy. The trial uses fresh random capabilities. Production invitations also need an admission design for name-and-PIN rooms and evidence about what a store can link by address and timing. [Size-class study](../../docs/rendezvous-latency-2026-09/angle-shrink-class-1.md) · [Admission, disclosure and proposed measurements](../../docs/rendezvous-latency-2026-09/optimization-plan.md)
