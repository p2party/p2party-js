# How quickly can two fresh peers find each other?

The subsequent compact profile reduces the fixed scan and supports long offers across successive slots. [Two-browser timings, network shaping and fault tests](compact-profile.md)

On 30 November 2026 two fresh peers on one M2 Max verified the same channel and reciprocal DTLS fingerprints in **654–731 ms** across six foreground Chromium trials at a 115 ms window. The median was **693.5 ms**. The browser had loaded the code and cryptography before the timer started. Each run created fresh identities, connection candidates, an invitation and two separately keyed in-tab stores. [Individual measurements](fast-handoff.jsonl)

| Timing from start                     | Median across six runs |
| ------------------------------------- | ---------------------: |
| First peer recognized                 |               206.5 ms |
| First identity HELLO opened           |               330.5 ms |
| Both peers verified the connection    |               693.5 ms |
| Aggregate request and response bodies |               37.12 MB |

The earlier two-second schedule took 11.565 s. Shortening the window alone exposed a 250 ms store timer. In three 150 ms reference trials both peers missed the 8.5-second study deadline. The new timer wakes according to the signed finalization and read offsets. The volatile store reuses the exact signed response bytes, the encoder streams ordered entries, and readers check independent objects eight at a time. Each reader still scans both complete stores. The early-read schedule keeps the eight public allocations, padding classes and five cover slots. [Earlier timings](README.md#what-the-browser-spent-on-discovery)

At a 115 ms window the same schedule with lazy ICE setup took 885–1,186 ms. The selected profile creates one fresh local ICE candidate pool per peer while the introduction is in flight. Only the host-only trial enables this option. The peer still signs and releases its description after identity admission, then checks the remote fingerprint. At 100 ms all six completed in 576–809 ms, consuming a median 40.48 MB. The Session Lab offers 115 ms because the 100 ms trial moved more bytes. The public local trial now starts with the fast profile. The two-second reference is available for comparison. [W3C, _WebRTC 1.0_, RTCConfiguration](https://www.w3.org/TR/webrtc/#dom-rtcconfiguration-icecandidatepoolsize) · [Claude-assisted September flight analysis](../../docs/rendezvous-latency-2026-09/angle-collapse-flights.md)

## Two browsers and durable stores

Two Chromium contexts also connected to two Bun HTTP stores with independent keys and SQLite databases. This harness verifies a session-v4 encrypted message in both directions and treats any append to a closed window as a failure. Its clock starts at each browser’s presence publication. The first runs used the schema 2 store.

| Window             | Result                                                                              |
| ------------------ | ----------------------------------------------------------------------------------- |
| 125 ms             | Timed out after 12 seconds with late appends                                        |
| 500 ms             | Both messages verified at about 3.0 seconds. Late appends failed the trial.         |
| 1,000 ms           | Both messages verified by 6.042 seconds. Both stores met the append deadlines.      |
| 2,000 ms reference | Both messages verified in about 12.2 seconds. Both stores met the append deadlines. |

The schema 2 store re-encoded the growing window for every accepted append. The schema 3 store writes the new slot as binary once. Allocation and finalization still take atomic snapshots. The same signed profile, full-durability SQLite mode and immutable read responses are used in both versions.

| Store CPU per full window | Schema 2 | Schema 3 |
| ------------------------- | -------: | -------: |
| Allocate eight senders    |   6.6 ms |   3.1 ms |
| Accept 40 appends         | 253.6 ms |  42.2 ms |
| Finalize                  |  25.0 ms |  36.0 ms |
| Serve two readers         |   1.1 ms |   0.9 ms |
| Total                     | 286.9 ms |  85.1 ms |

These are medians of three run medians on one M2 Max. Each run exercised nine windows and omitted its first window from the median. Claude’s September harness uses the real store handler with a controlled clock and no network socket. The following separate test used real HTTP, two SQLite files, two fresh Chromium contexts and two encrypted messages. Each time is the slower peer’s observed completion, measured from its own presence publication. [Every per-window CPU and two-browser timing](durable-store.jsonl)

| Window | Clean exchanges / attempts | Time for both messages | Cover outcome                             |
| ------ | -------------------------: | ---------------------: | ----------------------------------------- |
| 150 ms |                        0/4 |          0.885–0.954 s | Every exchange missed at least one append |
| 175 ms |                        2/4 |          1.058–1.240 s | Two exchanges missed appends              |
| 200 ms |                        4/4 |          1.115–1.287 s | Every scheduled append met its deadline   |
| 250 ms |                        1/1 |                1.532 s | All deadlines met                         |
| 500 ms |                        1/1 |                3.086 s | All deadlines met                         |

The four trials at each of the three shortest intervals in the table include an initial cadence test and a repeat at three requested launch phases. The records also include unsuccessful 125 and 160 ms probes. Meeting a one-second target across devices still requires the cover schedule to hold on both connections. Each active reader downloads 1,380,336 bytes from **each** store per window. At 115 ms that alone is **192 Mbit/s per peer**, before uploads and transport overhead. The next experiment should time the remaining finalization and WAN transfer, and test a smaller padded control class with complete ICE descriptions and an explicit oversized-description path. The September study also describes how a versioned responder offer could travel alongside an identity ACCEPT after admission. Either change needs the same cover, fault and disclosure tests. Liu and Tromer study a different way of privately recognizing pertinent messages, with its own detection and bandwidth assumptions. [Size-class analysis](../../docs/rendezvous-latency-2026-09/angle-shrink-class-1.md) · [Liu and Tromer, _Oblivious Message Retrieval_, CRYPTO 2022](https://eprint.iacr.org/2021/1256)

Liang, Liu, Tromer, Xie and Yu extend this line of work to streaming detection. A comparison for p2party would budget detector CPU as well as recipient traffic and test whether either store can link repeat reads. [Liang et al., _InstantOMR_, USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/liang)

## Which work belongs in WASM?

The pair already uses the compiled SDK cryptography. For custody scanning we separately timed the same 40 SHA-256 inputs in Chromium. Across 24 rotating comparisons, serial native Web Crypto took a median 1.0 ms, native calls in groups of eight took 0.8 ms, and compiled libsodium in groups of eight took 3.8 ms including the copies across the WASM boundary. Every digest was compared byte for byte. Repeat this comparison on the devices you plan to support. [Component benchmark](../../docs/rendezvous-latency-2026-09/bench/measure-slot-hash.mjs)

## Reproduce

Set `P2PARTY_PLAYWRIGHT` to an installed Playwright entry point if it is outside the checkout. The harness opens a new browser context per sample and counts timeouts. The two-store program prints a machine-readable `TIMING_SAMPLE` even when a trial fails.

```sh
bash examples/browser-rendezvous/build.sh /tmp/discovery.mjs
node examples/browser-rendezvous/measure.mjs /tmp/discovery.mjs src/cryptography/libcrypto.wasm --windows=115,100 --deadline-ms=4000
bun docs/rendezvous-latency-2026-09/bench/benchstore.ts --readers=2 --windows=9
bash docs/e2e/blind-two-store/build.sh
node docs/e2e/blind-two-store/run.mjs --scenario=healthy --window-ms=200 --slot-order=early-read --start-phase-ms=80 --deadline-ms=12000
bash docs/rendezvous-latency-2026-09/bench/build-slot-hash.sh /tmp/slots.wasm
node docs/rendezvous-latency-2026-09/bench/measure-slot-hash.mjs /tmp/slots.wasm
```
