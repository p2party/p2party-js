# @p2party/net API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/net`

### Functions

- [`createSeatRelayIssuer({ storeOrigin, seat, fetchImpl = globalThis.fetch, })`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L313) → `RelayIssuer`
  Obtain and return a grant at the primary store that issued this introduction seat.
- [`createSignalingRelayIssuer(signaling: RelaySignaling)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/signalingRelayIssuer.ts#L57) → `RelayIssuer`
- [`directIceConfiguration(config: RTCConfiguration)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/directIce.ts#L2) → `RTCConfiguration`
  A STUN binding discovers a reachable address. TURN creates a data relay.
- [`handleRelayReply(channel: object, reply: RelayReply)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/signalingRelayIssuer.ts#L49) → `void`
  A relay reply that arrived on the socket `channel`.
- [`hasRelayCandidate(value: string)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/directIce.ts#L20) → `boolean`
  Handles an individual trickled candidate and complete, signed SDP.
- [`loadDirectory(origins: readonly string[], signal?: AbortSignal | undefined, fallbackVerifier?: DescriptorVerifier | undefined)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/directory.ts#L44) → `Promise<ServerDescriptor[]>`
  Resolve precisely the supplied origins. Signed peer suggestions are returned as data. A browser can show them for selection without contacting them on join.
- [`observeIceConnection(pc: RTCPeerConnection, observe: (event: IceObservation) => void, signal: AbortSignal)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/iceObservation.ts#L109) → `(() => Promise<void>) | undefined`
- [`parseFingerprintFromSdp(sdp: string)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/sdpFingerprint.ts#L11) → `Uint8Array<ArrayBufferLike>`
  Raw bytes of the `a=fingerprint:sha-256 XX:XX:...` line in an SDP blob. Throws if no sha-256 fingerprint attribute is present, or if the one found doesn't decode to exactly 32 bytes.
- [`pick(directory: readonly ServerDescriptor[], role: keyof DirectoryRoles, { distinctOperators = role === "introduce" ? 2 : 1, prefer = [], }?: { distinctOperators?: number; prefer?: readonly string[]; })`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/directory.ts#L77) → `{ servers: ServerDescriptor[]; sameOperator: boolean; }`
  Choose distinct origins, preferring different operator keys when possible.
- [`pickForRoom(directory: readonly T[], role: "signal", locator: Uint8Array<ArrayBufferLike>, down?: ReadonlySet<string>)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/directory.ts#L160) → `T[]`
  Rank the signal-role instances of a signed directory for one room, best first (rendezvous hashing). Every member and arrival that knows the room's locator reaches the same instance with no traffic between instances. When an instance is removed, only the rooms that ranked it first move, to their next-ranked instance.
- [`readBoundedBody(response: Response, limit: number, onBytes?: ((bytes: number) => void) | undefined)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/boundedBody.ts#L6) → `Promise<Uint8Array<ArrayBufferLike>>`
  Read a response body of at most `limit` bytes. A server or an HTTP intermediary can omit Content-Length, so the decoded body is bounded as it arrives.
- [`readRelayGrant(value: unknown)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L124) → `TurnCredentials`
- [`relayElapsedMs()`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L203) → `number`
- [`relayLeasePool(operators: readonly EligibleRelay[], now?: () => number)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayLease.ts#L16) → `{ acquire: (signal: AbortSignal) => Promise<RelayLease>; }`
  Request a replacement before returning the active allocation. The caller commits the handoff only after the new ICE path works. A refused operator yields to the next.
- [`reportIceStats(pc: RTCPeerConnection, stats: RTCStatsReport)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/iceObservation.ts#L102) → `void`
- [`retryRelayReturn(until: number, release: () => Promise<void>, clock?: { now: () => number; wait: (ms: number) => Promise<void>; })`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L213) → `Promise<void>`
  Timed against the original issue request, independent of the operator's wall clock.
- [`roomInstanceScore(locator: Uint8Array<ArrayBufferLike>, origin: string, operatorKey: string)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/directory.ts#L129) → `Uint8Array<ArrayBufferLike>`
  The rendezvous score of one signaling instance for one room: SHA-512("p2party/pick-for-room/v1\0" ‖ locator ‖ utf8(origin) ‖ "\0" ‖ utf8(operator.key)), read as an unsigned big-endian number.
- [`selectedIcePair(stats: RTCStatsReport)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/iceObservation.ts#L52) → `{ id: string; localType: RTCIceCandidateType; remoteType: RTCIceCandidateType; } | undefined`
  An early diagnostic getStats() can leave Chromium's certificate check with a cached pre-DTLS snapshot. Read the report already taken by the handshake.
- [`solveAdmissionWork(value: AdmissionChallenge, { signal }?: { signal?: AbortSignal; })`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/admissionWork.ts#L138) → `Promise<{ challenge: string; nonce: string; }>`
  Solve the server's admission challenge: in a worker, so that the page goes on (loading what comes next, drawing) while it searches; on the page, turn by turn, where there is none.
- [`throughRelay(stats: RTCStatsReport, relayAddresses: ReadonlySet<string>)`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/iceObservation.ts#L83) → `boolean | undefined`
  Whether a link that may not use a relay runs through one, from its selected pair. Each rule alone makes it relayed: - a relayed candidate at either end; - a remote address the browser shows that is among the operators' relay addresses this browser knows (canonicalIp), whatever type the peer claimed for it. A peer-reflexive remote passes: Chromium shows no address for one, and a member on the same network (mDNS names) or behind an endpoint-dependent NAT reaches this browser just so. A peer this browser links to directly learns its address anyway, so routing through a relay shows the operator nothing that peer could not report. Addresses are compared here and never reported.

### Classes

- [`RelayRefusal`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L98)

### Values

- [`HOSTED_RELAY_LIFETIME_MS`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L210)
- [`VERSION`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/version.ts#L4)
  This package's version, as its package.json gives it.

### Types

- [`AdmissionChallenge`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/admissionWork.ts#L1)
- [`EligibleRelay`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayLease.ts#L5)
  Operators explicitly eligible for this connection, in local preference order.
- [`IceObservation`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/iceObservation.ts#L5)
  Aggregate observations of the current data connection. Addresses, candidate lines, browser stats IDs and descriptions never leave this function.
- [`RelayIssuer`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayIssuer.ts#L93)
  - `requestRelay(options?: Options | undefined)` → `Promise<TurnCredentials>`
  - `returnRelay(grant: TurnCredentials, options?: Options | undefined)` → `Promise<void>`
- [`RelayLease`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/relayLease.ts#L9)
  - `release()` → `Promise<void>`
- [`RelayReply`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/signalingRelayIssuer.ts#L19)
- [`RelaySignaling`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/signalingRelayIssuer.ts#L26)
  A logged-in signaling socket, as the relay exchange uses it.
  - `send(frame: string)` → `void`
  - `onClose(listener: () => void)` → `() => void`
  - `current()` → `boolean`
  - `sign(message: Uint8Array<ArrayBuffer>)` → `Promise<string>`
- [`TurnCredentials`](https://github.com/p2party/p2party-js/blob/net-v0.1.1/packages/net/src/turnCredentials.ts#L2)
  A TURN grant, as the relay issuer hands it out.
