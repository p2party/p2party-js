# Benchmarks

Measurements on an Apple M2 Max, macOS arm64, 7 December 2026. A local cryptographic operation, a loopback WebRTC transfer and a mobile-network room join measure different parts of the stack.

## Peer-to-peer room networking

Two fresh headless Chromium 159.0.8154.6 contexts ran the production room implementation. The harness carried the invitation and reply through Playwright as an existing application would. ICE allowed loopback host candidates. The peers then used real WebRTC data channels. There were no introduction stores, TURN allocations, public signaling servers or WAN round trips in this test.

| Operation                                                   |      p50 |      p95 |          Range |
| ----------------------------------------------------------- | -------: | -------: | -------------: |
| Create offer, answer, certify and reach ready on both peers | 170.9 ms | 178.2 ms | 165.7–178.2 ms |
| First text, from sender call to guest callback              |   192 ms |   196 ms |     188–196 ms |
| Send 1 MiB and observe SHA-512 verified bytes at the guest  |  92.8 ms |  96.7 ms |   88.2–96.7 ms |

Ten trials follow one discarded warm-up. Each trial admits a pair, sends its first text, then sends the file over the warm connection. Admission excludes browser, WASM and room startup. The file timer includes the sender completing, receiver-side hashing and the harness observing the result. The first-text and subsequent-file figures should be compared with the same workload in another run. Percentiles use nearest rank. With ten trials p95 is the slowest observed run. All ten received files matched the sender's SHA-512. [Raw trials](benchmarks/rooms-2026-12-07.jsonl) · [Browser runner](../tests/browser/roomTimings.browser.mjs)

A separate 6 December production run on the preceding SDK measured three desktop-to-iPhone link joins in 5.4–7.0 s and two phone reloads in 0.8 and 1.3 s. Four words-and-PIN attempts failed before a lookup fix. The phone then joined by words in 2.9 and 3.5 s. These small samples illustrate the extra cost and failure modes of mobile networking. [Production field note](https://p2party.com/blog/what-one-computer-could-not-show-us/)

On 8 December a production iPhone 15 Pro guest received the first chat message 3.086 s after reload and exchanged messages in both directions by 3.200 s. Returning from the background took 0.316 s to first delivery. During a separate call the participant switched from cellular to Wi-Fi and confirmed that incoming sound and video resumed automatically. The switch itself was untimed. [Field note](https://p2party.com/blog/a-room-call-from-cellular-to-wifi/)

### Two-member host reload on 8 December

An earlier local run took 27.5 s to deliver the first chat message after the original host reloaded. With rooms 0.1.5, three local Chromium runs took 1.16, 1.22 and 1.71 s. In a separate case we closed the host’s tab and a third browser used the original invitation and exchanged messages with its successor.

With the candidate website and public signaling operators, two Chromium host reloads took 2.24 s each to first delivery. With a Chromium guest, a desktop WebKit host took 2.48 s and a Firefox host took 3.43 s. Each host replied and each used one signaling knock and zero blind reservations. These are individual browser runs on one computer. The physical iPhone guest results above measure a different path.

### Adaptive encrypted room calls

Two Chromium profiles ran an authenticated room with real per-recipient envelopes and generated camera and microphone input. Encoded-frame worker timing paired the sender’s encryption and the recipient’s authenticated decryption by frame counter. Across 3,794 audio frames and 900 video frames, both media kinds took 0.3 ms at p95 and 0.4 ms at p99 combined. The measurement excludes key setup, worker dispatch, encoding, transport, playout and device latency. The application adds a 4-byte sequence and a 16-byte authentication tag per frame.

Linux applied loss and rate limits to a shared virtual network. At 512 kbit/s with 2% random loss and 30 ± 8 ms delay per transit, camera-to-render age was 141 ms at p50 and 147 ms at p95. The receiver concealed 1.7% of audio samples. At 115 kbit/s with 5% loss and 45 ± 10 ms transit delay, video age reached 669 ms at p95 and the receiver concealed 12.0% of audio samples. After capacity returned, the final eight seconds contained 115 distinct camera timestamps and zero concealed samples. These are one-way synthetic media measurements. An actual camera or several simultaneous speakers can produce different results.

The sender rendered a timestamp and a separate check value into the camera image. The receiver sampled the rendered video and accepted timestamps whose check value matched. In a separate device-local trial, a physical iPhone 15 Pro decoded 104 encrypted VP8 frames. Its paired sender and receiver transforms took 1 ms at p95 on Safari’s timer. That trial measured both worker directions on the same handset.

## Public package operations

Node 26.14.0 on the same machine. Each operation runs five times to warm up, then one request at a time for the indicated number of samples. KEM timings exclude loading WASM and disposing of handles. Session handshake timings include both ends, memory queues and channel setup with existing identities. The session data test includes both encryption and decryption.

| Operation                                            | p50 (ms) | p95 (ms) |  Samples |
| ---------------------------------------------------- | -------: | -------: | -------: |
| ML-KEM-768 key generation                            |   0.1497 |   0.2153 |       50 |
| ML-KEM-768 encapsulation                             |   0.1731 |   0.2056 |       50 |
| ML-KEM-768 decapsulation                             |   0.2005 |   0.2174 |       50 |
| ML-KEM-768 + X25519 key generation                   |   0.3217 |   0.3784 |       50 |
| ML-KEM-768 + X25519 encapsulation                    |   0.5157 |   0.5718 |       50 |
| ML-KEM-768 + X25519 decapsulation                    |   0.6798 |   0.7121 |       50 |
| HQC-5 key generation                                 |   2.3042 |   2.4375 |       50 |
| HQC-5 encapsulation                                  |   4.4033 |   4.5464 |       50 |
| HQC-5 decapsulation                                  |   9.3134 |   9.5404 |       50 |
| Two-peer authenticated handshake, memory queues      |   5.4428 |   7.1457 |       50 |
| Encrypt and decrypt 1 KiB, established session       |   1.8501 |   1.9835 |       50 |
| Strict base64url decode, 1 KiB                       |   0.0008 |   0.0013 | 50 × 100 |
| Read bounded 64 KiB response, in memory              |   0.0146 |   0.0534 |       50 |
| Canonical encode and strict decode, one uint32 field |   0.0013 |   0.0026 | 50 × 100 |
| Restore an encrypted one-account testnet backup      |   1.6331 |   1.9488 |       20 |

For the two batched rows, each sample is the mean per operation in a batch of 100. The bounded-response row constructs and consumes an in-memory Response. The wallet row restores a generated, encrypted single-account backup with its recovery code. [Raw results and runtime](benchmarks/node-2026-12-07.jsonl) · [Node runner](../examples/package-timings.mjs)

## Reproduce

From the repository with its [build prerequisites](../CONTRIBUTING.md) and the WASM built:

```sh
npm run build
node examples/package-timings.mjs
PLAYWRIGHT_MODULE=/absolute/path/to/playwright/index.mjs bun --no-env-file tests/browser/roomTimings.browser.mjs
```

Install Playwright's matching Chromium before the browser run. The Node runner can also be copied into an empty Node 26 project with these packages installed:

```sh
npm install --save-exact @p2party/crypto@0.1.4 @p2party/protocol@0.1.5 @p2party/wallet@0.1.4 @p2party/session@0.1.1 @p2party/net@0.1.1 @p2party/rendezvous@0.1.1
```

For two-store discovery timings, the [rendezvous study](../examples/browser-rendezvous/README.md#what-the-browser-spent-on-discovery) reports time to presence, identity verification and handoff, plus the bytes moved by each delivery profile.
