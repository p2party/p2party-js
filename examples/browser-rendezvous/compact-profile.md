# Blind discovery with smaller fixed slots

Two Chromium peers exchanged verified messages in **815–920 ms** across four starts at different phases of a 145 ms window. Each peer read **282,592 carrier bytes per window** across two durable HTTP stores on the same M2 Max. The earlier profile needed 2,760,672 bytes, 9.77 times as much. These times start with publication of presence and end when the slower peer verifies its application message. They exclude loading the page and its cryptography. [Try with your own stores](https://p2party.com/blind-chat/) · [Per-peer timing records](compact-trials.jsonl)

| Experiment                                                                 | Window | Result                                                                                                           |
| -------------------------------------------------------------------------- | -----: | ---------------------------------------------------------------------------------------------------------------- |
| Four Chromium starts, two store processes                                  | 145 ms | Both directions verified in 815, 851, 881 and 920 ms. All scheduled append deadlines held.                       |
| Four more starts on the same machine                                       | 160 ms | Both directions verified in 901–1,010 ms. All four passed.                                                       |
| Chromium download limited to 20 Mbit/s per peer                            | 145 ms | Both messages verified by 1.691 s. Three chunk reads timed out at one store, which failed the healthy-run check. |
| Same download limit                                                        | 500 ms | Both messages verified by 3.128 s with clean reads and writes.                                                   |
| Offer and answer each extended by 5,000 bytes                              | 200 ms | Both signed descriptions took the large class. Both application messages verified by 14.828 s.                   |
| Healthy, one store killed, one withholding, or one unreachable by one peer | 500 ms | All four scenarios passed their topology, custody and delivery checks.                                           |

Claude’s September investigation measured complete offers of 692–1,002 bytes. It also found that the largest pair-control payload, including encrypted protocol-v4 traffic, is larger than a maximum-size session description. Trimming the signed payload ceiling would affect both. The new profile changes how an operation travels between the peer and the stores. The receiving peer recovers the original signed bytes, including every ICE candidate. [Earlier sizing study](../../docs/rendezvous-latency-2026-09/angle-shrink-class-1.md) · [September timing synthesis](../../docs/rendezvous-latency-2026-09/optimization-plan.md)

Public chat uses `experimental-compact-v1`. At setup, the host’s browser verifies both stores’ signed descriptors and routes and finds their common window interval. The guest receives those settings in the private link and each browser verifies the descriptors again when connecting. The profile keeps eight allocation places, five scheduled writes per peer per store, and forty objects per store scan. The two fixed ciphertext sizes are 4,352 and 2,048 bytes. Each fits its own public cover. Short operations travel in one slot. A longer operation uses its role’s scheduled slot across successive windows. Each store acknowledges each piece independently. A reader checks a complete copy from that store before crediting it with the operation.

The private fragment header contains a discriminator, a random 16-byte group identifier, a big-endian four-byte total length and a two-byte index. The geometry fixes the stride. Readers check lengths and indices before retaining a piece, bound partial groups to sixteen per store, ignore duplicates and expire a group after an interval scaled to its piece count. Reassembled operations pass the existing canonical decoding, signature and lifetime checks. All reads and uploads follow the signed schedule throughout. Store identities, the visible profile, peer IP addresses and the time a browser spends connected still matter for privacy.

The limited-download trial used Chromium’s traffic emulation with zero added latency. Wide-area trials with independent operators, mobile browsers and real loss remain open. Research on oblivious message retrieval considers different assumptions about the work performed by servers. Liu and Tromer’s construction provides a useful comparison when evaluating the remaining full-batch cost. [Liu and Tromer, _Oblivious Message Retrieval_, IACR ePrint 2021/1256](https://eprint.iacr.org/2021/1256)

## Reproduce

The website's one-tab fast trial also uses compact slots. Six fresh foreground Chromium runs at 115 ms verified discovery in **631–706 ms** (median 671.5 ms) and exchanged **3.85–3.93 MB** between the two peers and their in-tab stores. That timer begins before peer setup and stops at discovery handoff. The two-browser rows above also require verified application messages.

Build the browser harness and run it with the SDK’s pinned toolchain and Playwright installed. The harness checks the recovered 140,005-byte and 9,005-byte application messages and searches store request bodies for private material. The long-description test adds an SDP extension attribute while keeping the browser’s real ICE credentials, candidates and DTLS fingerprints. [Begen, Kyzivat, Perkins and Handley, _SDP: Session Description Protocol_, RFC 8866, §5.13](https://www.rfc-editor.org/rfc/rfc8866.html#section-5.13)

```sh
bash docs/e2e/blind-two-store/build.sh
node docs/e2e/blind-two-store/run.mjs --scenario=healthy --slot-order=compact --window-ms=145 --start-phase-ms=35
node docs/e2e/blind-two-store/run.mjs --scenario=healthy --slot-order=compact --window-ms=200 --start-phase-ms=35 --sdp-padding-bytes=5000
node docs/e2e/blind-two-store/run.mjs --scenario=healthy --slot-order=compact --window-ms=500 --start-phase-ms=35 --downlink-mbps=20
node docs/e2e/blind-two-store/run.mjs --scenario=all --slot-order=compact --window-ms=500 --start-phase-ms=90
```
