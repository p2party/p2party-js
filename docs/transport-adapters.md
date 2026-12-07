# Use a different transport

The libraries expose three places to integrate. Choose the highest layer your endpoints and transport can support.

| Layer                          | What the application gets                                                                                 | What the application supplies                                                                          |
| ------------------------------ | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| [Crypto](../packages/crypto)   | ML-KEM, the X25519 hybrid, HQC-5, signing and authenticated encryption                                    | A runtime with the package’s WASM and Web Crypto, trusted keys, a specified protocol and a wire format |
| [Session](../packages/session) | Authenticated two-party handshake, Double Ratchet, fixed-size data frames and sparse post-quantum healing | Trusted peer identity, channel binding, a duplex record carrier and secure persistence                 |
| [Rooms](../packages/rooms)     | WebRTC peer connections, signed membership, recipient-specific envelopes, file transfers and recovery     | Browser WebRTC, a contact signer, invitation carrier, network policy and UI                            |

## A Matrix client extension

Two cooperating clients could use their existing Matrix conversation to agree to a separate live peer session. An extension would bind each verified Matrix device to its p2party contact card, carry the room invitation and reply in an authenticated exchange, then enable its drawing, voice-note or file UI once the two browsers report a usable WebRTC connection. Check invitation sizes against the carrier’s limit. A user must consent before the direct connection exposes a network address to their peer. Room admission, removal and device replacement need an explicit mapping to the app’s membership policy. The [manual invitation example](../packages/rooms#connect-two-browsers-with-your-own-invitation-carrier) shows both ends.

An extension that carries session envelopes through Matrix itself faces a different constraint. One 65,490-byte frame uses **87,320 base64 characters**, before its 64-byte root, JSON keys, signatures or any Matrix encryption overhead. Matrix limits a complete event to 65,536 bytes. A separate binary channel or a size-bounded attachment protocol can carry the envelope. Such a protocol must bind the attachment to its sender and room, bound its reassembly state, handle duplicates and supply complete records in order. Matrix clients need an implementation of the extension to interpret the result. Matrix room membership, its normal encrypted history and p2party’s live peer roster have separate lifetimes. [Matrix event format and limits](https://spec.matrix.org/latest/client-server-api/#size-limits)

## A LoRa gateway or radio plugin

Start with the link budget. LoRa is a radio modulation. LoRaWAN adds a network protocol whose application payload allowance depends on the selected region and data rate. A custom LoRa link has the budget its own framing can support. A JavaScript gateway can run the shipped WASM. A small end device needs a compatible implementation, enough memory and interoperable test vectors for the selected suite. [LoRaWAN regional parameters](https://resources.lora-alliance.org/technical-specifications/rp002-1-0-5-lorawan-regional-parameters)

| Bytes to transport                                 |     Size | Fragments with 100 useful bytes available |
| -------------------------------------------------- | -------: | ----------------------------------------: |
| ML-KEM-768 public key, once if already provisioned |  1,184 B |                                        12 |
| ML-KEM-768 encapsulation ciphertext                |  1,088 B |                                        11 |
| HQC-5 encapsulation ciphertext                     | 14,421 B |                                       145 |
| One padded p2party session frame                   | 65,490 B |                                       655 |

The 100-byte payload is an illustration. Each row is rounded up and excludes fragment headers, retransmissions and acknowledgments. Device provisioning can move public keys off the radio path. The [KEM example](../packages/crypto#exchange-a-post-quantum-secret) shows the values that both endpoints need and which bytes cross the link. A smaller application protocol needs a reviewed construction for authentication, encryption, key derivation and replay handling. The package also exposes a hybrid HPKE PSK profile for applications with a pre-shared key.

Another design terminates radio framing at a gateway and uses WebRTC rooms or relay grants on the IP side. A gateway that decrypts application data becomes a trusted endpoint. End-to-end encryption through the gateway requires the remote endpoints to hold the keys. On-air tests should count fragments, losses, retransmissions, airtime and power at the chosen data rate. The [benchmarks](benchmarks.md) cover local CPU and browser networking. Matrix clients and radio hardware have yet to be benchmarked here.

## What observers learn

- **Session padding.** Payloads that fit the same number of 65,490-byte cells share a wire length. The receiver recovers the true length after authentication. The root, handshake flights, frame count, packetization and idle intervals have their own shapes. A carrier can expose additional metadata. [Run the frame example](../packages/session#see-what-padding-hides)
- **Rendezvous cover.** A delivery profile sets the geometry and timing of public store reads. Smaller windows can shorten discovery while increasing bytes per second. How much an operator learns depends on which stores and network paths it can observe. [Measured profile trade-offs](../packages/rendezvous#scheduled-reads-and-their-cost)
- **Forwarding.** A TURN operator can observe the allocations, endpoint addresses, timing and volume. A room member can forward ciphertext addressed to another member. A forwarder that is also an intended recipient can read its own copy. Fixed-size data cells add length privacy to an active transfer. Continuous cover during idle room periods would require a scheduler. [Security model and limits](protocol-v4-security.md)
