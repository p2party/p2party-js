# Store-free session API

`p2party/session` exposes protocol-v4 without IndexedDB, OPFS, WebRTC,
signaling, `window`, or `localStorage`. It still requires WebCrypto,
WebAssembly, secure identity storage, and a transport supplied by the
application.

The public surface is:

```ts
import {
  createSession,
  generateSessionIdentity,
  restoreSession,
  PROTOCOL_VERSION,
  SessionReplayError,
  WIRE_CHUNK_FRAME_LEN,
  type CreateSessionOptions,
  type EncryptedSessionMessage,
  type GenerateSessionIdentityOptions,
  type GeneratedSessionIdentity,
  type HandshakeTransport,
  type LocalSessionIdentity,
  type P2PartySession,
  type RoomPqMode,
  type SessionAuth,
  type SessionChannelBinding,
  type SessionControlOutput,
  type SessionCryptoOptions,
} from "p2party/session";
```

## Introduction and relay admission

The same entry point exports `solveAdmissionWork(challenge, { signal })`. It returns the signed challenge string and a 16-digit hexadecimal nonce. The solver uses native WebCrypto SHA-512 and accepts an abort signal while searching. It searches in a worker of its own (made from a blob URL, so a page's `worker-src` must allow `blob:`), which the signal terminates; where there is no worker (Node) or one cannot start, it searches on the calling thread and gives the event loop a turn every 8 ms. Chromium resolves a digest without such a turn, so a search on the page used to hold it for the whole search, up to 1.7 s at 19 bits on a desktop.

`createSeatRelayIssuer({ storeOrigin, seat })` binds a relay grant to the primary store that issued this introduction. After direct ICE fails, call `requestRelay({ signal })` for TURN URLs and credentials. Keep the grant in memory and call `returnRelay(grant, { signal })` on that issuer once both peers confirm delivery over their direct path. The application supplies the authenticated channel for ICE renegotiation. A scheduled-cover session waits for direct connectivity.

## Server directory

`loadDirectory(origins, signal?)` fetches the signed descriptor from each selected HTTPS origin. It checks the origin, the operator’s Ed25519 signature, the protocol version and the issue time. Requests omit credentials and referrers. Entries with invalid signatures, expired timestamps or failed requests are skipped. The returned `peers` list contains suggestions that the caller can present for selection.

`pickForRoom(directory, "signal", locator, down?)` ranks the signal-role entries for one room by SHA-512 rendezvous hashing over the locator, each origin and its operator key, highest score first, once per origin and without the origins in `down`. Every member and arrival that knows the locator reaches the same instance; removing one instance moves only the rooms that ranked it first.

`deriveOneRoomDoor(name, pin, { wasmBinary }?)` derives a room door's PIN key, locator and locator commitment from two words and four PIN words, and `createOneRoomDoor(name?, { wasmBinary }?)` issues fresh ones. The locator depends on the PIN. [Room API](room-api.md#the-words-and-pin-door)

`pick(directory, "introduce")` selects up to two origins offering introductions. It prefers different signing keys and sets `sameOperator` when every selected entry uses one key. An operator can control several keys. Other roles default to one result. Pass `{ distinctOperators, prefer }` to change the requested count and origin preference. `readServerDescriptor(value, origin, now?)` verifies an individual descriptor and returns `undefined` when it fails verification. A descriptor names signaling protocol 8, the door's (`DOOR_PROTOCOL_VERSION`), which is the only one p2party-server speaks. Its relay role names the relay's public addresses (`addresses`: one to four distinct IPs, IPv4 in dotted decimal, IPv6 in lower-case RFC 5952 form, with no brackets, zone or IPv4-mapped form); `relayAddresses(value)` is that rule, and a descriptor that breaks it is refused.

## Confirmed messages and room controls

Start with an authenticated ML-KEM-1024 pair session. Call `session.createConfirmedMessageChannel(policy)` with the verified room anchor, policy digest, epoch and ordered local and remote member identifiers. Each identifier and digest is 64 bytes. Select `mlkem1024-hqc5-v510-v1`. A coordinator can forward messages between the logical pair. Each endpoint verifies membership and the current policy before creating the channel.

Each receiver sends `await channel.prepare()` ahead of its peer’s next message. On receiving an exchange control, call `await channel.acceptControl(packet)` and forward its reply whenever it returns one. The sender’s `channel.seal(messageId, plaintext)` waits for confirmation and consumes one exchange for this recipient. The receiver calls `channel.open(packet)`, deduplicates the 64-byte message ID, and prepares the next exchange. Retain the original encrypted packet for delivery retries. Other room traffic uses `sealRoomControl(kind, bytes)` and `openRoomControl(packet)`. Dispatch on the authenticated kind. Adopting the confirmed channel disables the pair session’s raw message and snapshot operations. A new authenticated epoch requires new channels.

The exchange binds both public keys, ciphertexts, shared secrets and the pair context using HKDF-SHA-512. ML-KEM-1024 is standardized in FIPS 203. HQC-5 uses the upstream v5.1.0 parameter revision. The combiner and confirmation protocol have no independent security review. A room’s identity signature provides its authentication strength. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227, §4.6.2](https://csrc.nist.gov/pubs/sp/800/227/final) · [HQC v5.1.0](https://gitlab.com/pqc-hqc/hqc/-/tags/v5.1.0)

In the Linux arm64 local browser fixture, sixteen warmed exchanges with the HQC worker took the following times with SDK 0.22.0. Since 0.23.0 the HQC-5 polynomial multiplication is about twenty times faster, so these times are upper bounds. One exchange used three encrypted controls totaling 49,236 bytes before transport framing. Seventeen separate exchanges would spend 837,012 control bytes. These measurements exclude real-network latency, ICE, mobile hardware and application delivery confirmation.

| Browser engine        | Median | 95th percentile | Longest 16 ms UI timer interval |
| --------------------- | -----: | --------------: | ------------------------------: |
| Chromium 159.0.8154.6 | 526 ms |          536 ms |                           20 ms |
| Firefox 159.0         | 331 ms |          373 ms |                           22 ms |
| WebKit 27.2           | 250 ms |          257 ms |                           23 ms |

The worker receives the pinned WASM bytes already loaded in the page. Active rooms share it. The message exchange uses native WebCrypto ML-KEM-1024 when the runtime advertises encapsulation and decapsulation. The compatibility implementation is pinned FIPS 203 C compiled to WASM.

## Files over an existing group connection

Give each logical recipient a confirmed channel. Call `createConfirmedFileSender(channel, messageId)` once per recipient and send its encrypted `header`. The receiver calls `openConfirmedFileReceiver(channel, header)`. For each padded write produced by `createRoomFileCodec({ wasmBinary }).encode(file, signal)`, transmit `await sender.sealWrite(index, write)` in order, starting at index zero. On the other side, feed `await receiver.openWrite(index, packet)` to the file codec’s receiver. Destroy both handles after the transfer. Each write adds 28 bytes to the codec output. The file uses one confirmed exchange per recipient, even when it contains many writes.

The codec checks the complete file’s SHA-512 and returns a browser `File` after verification. The carrier handles authorization, acknowledgments and duplicate suppression. Keep the original encrypted records while retransmission is possible. The group codec retains incomplete files in the open session. Named rooms additionally have an IndexedDB outbox.

## End-to-end group envelopes

A coordinator that forwards group messages should carry ciphertext it cannot open. `createGroupEnvelopes(scope, { wasmBinary }?)` keeps, for each other member, a pool of that member's single-use prekeys: X25519, ML-KEM-1024 and HQC-5 v5.1.0 public keys. The scope names the certified group anchor, the 64-byte SHA-512 of the certified message policy, this member's 64-byte digest and a `sign` callback for its certified group identity. The suite identifier is `GROUP_ENVELOPE_SUITE` (`x25519-mlkem1024-hqc5-v510-envelope-v1`). Pass `wasmBinary`, as for the other session entry points, to build the module and the HQC worker from those bytes with no loader or network, for example in a saved single-file page.

`advertise(peer, 2 | 7)` returns a signed batch that brings the prekeys outstanding at `peer` up to the target, or `null` without signing when enough are outstanding. Send it to that member. The member passes it to `acceptAdvert(from, advert, verify)` with a callback that checks the sender's certified signature. A batch is refused before anything changes when its scope, sender, addressee, sizes or signature are wrong, when it replays identifiers, or when the sender would have more than seven unused prekeys. `available(peer)` counts the prekeys of `peer` this member can still seal to.

A generation is a 6-byte millisecond time followed by 10 random bytes and is compared by time first. A member accepts from a peer only the newest generation it has seen from that peer and refuses one more than five minutes ahead of its own clock. A batch from a newer generation, made after the sender reloaded or reset the pair, replaces the sender's older prekeys and makes this member forget the prekeys it advertised to that sender, so its next `advertise` returns a fresh batch. After `dropPeer(peer)`, only a strictly newer generation from that peer is accepted, and this member starts a newer generation toward it. These floors last as long as the instance.

`advertise` also accepts a target of 1, for a one-time prekey such as a room door's admission prekey. Each content key offers `receipt(data)`, a 64-byte HMAC-SHA-512 token under a key derived from the content key: only the sender and that key's recipients can make one.

A live pair session's `exportSecret(label)` derives 64 bytes from its handshake exporter for records that travel beside the uniform cells; `SESSION_CELL_PLAINTEXT_BYTES` (61,912) is what one cell carries.

`sealKey(id, recipients, signal?)` draws a random content key for the 64-byte message ID and wraps it once per recipient. It spends one prekey of each recipient and waits, abortably, while any recipient has none. Encrypt the content once with `key.seal(index, bytes)`: text uses index 0, a file one index per write. Each index takes exactly one plaintext. Forward the body with exactly one capsule per recipient. The recipient calls `openKey(from, id, capsule)` and `key.open(index, body)`. A successful open erases the prekey secret. Reopening the same sender and ID returns the cached key until `release(from, id)`; the cache keeps 256 keys. A capsule that fails to authenticate leaves the prekey unused. `GroupEnvelopeUnknownKey` means this browser no longer holds the named prekey, for example after a reload; ask the sender to seal again. `dropPeer(peer)` and `destroy()` erase secrets and reject waiting seals. Content indices are safe non-negative integers, up to 2⁵³ − 1.

The envelope provides confidentiality and binds each capsule to the sender digest, the recipient, the prekey's generation and identifier and the message ID. It does not authenticate the sender or the body. Sign the plaintext with the sender's own identity and verify that signature after `openKey` and `open`, before using the data; p2party.com signs its texts and file writes and checks a hash of each whole file. Detecting truncation of multi-part content is likewise the caller's job. A relay that knows a recipient's advertised public keys can spend that recipient's prekeys with bogus capsules. That amounts to dropping the messages, and the caller's re-seal path recovers them.

An advertisement is `version(1) ‖ groupAnchor(64) ‖ policyDigest(64) ‖ from(64) ‖ to(64) ‖ generation(16) ‖ count(1)`, then per prekey `id(8) ‖ x25519(32) ‖ mlkem1024(1,568) ‖ hqc5(7,237)`, then a `u16` signature length and the signature: 274 + 8,845 n bytes plus the signature. A capsule is `id(8) ‖ ephemeral x25519(32) ‖ ML-KEM ciphertext(1,568) ‖ HQC ciphertext(14,421) ‖ nonce(12) ‖ wrapped key(48)`, 16,089 bytes per recipient. The wrap key is HKDF-SHA-512 over all three shared secrets, bound to the scope, both members, the prekey's generation and identifier, the message ID, all three public keys and all three ciphertexts. The sender encapsulates to each prekey as soon as its advertisement arrives, so `sealKey` only derives the wrap key and encrypts. An instance keeps at most 64 such precomputed encapsulations, about 1 MiB, and wipes each when it is used, when a newer generation replaces its prekey, and on `dropPeer` and `destroy`. Measured in headless Chromium 159 on an Apple M2 Max, HQC-5 takes 2.2 ms per key pair, 4.3 ms per encapsulation and 8.9 ms per decapsulation. Browsers run HQC in a pool of up to four workers, one fewer than the logical cores. Decapsulations from one sender run in order, those from different senders in parallel; advertisements and seals never wait for them.

## Complete Node/Bun example

This executable example uses two in-memory byte pipes. Replace those pipes with
your socket, stream multiplexer, native bridge, or other message transport.

```ts
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import {
  createSession,
  generateSessionIdentity,
  restoreSession,
  type HandshakeTransport,
} from "p2party/session";

const require = createRequire(import.meta.url);
const wasmBinary = Uint8Array.from(
  await readFile(require.resolve("p2party/libcrypto.wasm")),
);
const cryptoOptions = { wasmBinary };

const makePipe = (): HandshakeTransport => {
  const queued: Uint8Array[] = [];
  const waiters: Array<(bytes: Uint8Array) => void> = [];
  return {
    send(bytes): void {
      const owned = Uint8Array.from(bytes);
      const waiter = waiters.shift();
      if (waiter) waiter(owned);
      else queued.push(owned);
    },
    recv(): Promise<Uint8Array> {
      const bytes = queued.shift();
      return bytes
        ? Promise.resolve(bytes)
        : new Promise((resolve) => waiters.push(resolve));
    },
  };
};

const [aliceIdentity, bobIdentity] = await Promise.all([
  generateSessionIdentity(cryptoOptions),
  generateSessionIdentity(cryptoOptions),
]);

const aliceToBob = makePipe();
const bobToAlice = makePipe();
const channelId = globalThis.crypto.getRandomValues(new Uint8Array(16));
const aliceFingerprint = globalThis.crypto.getRandomValues(new Uint8Array(32));
const bobFingerprint = globalThis.crypto.getRandomValues(new Uint8Array(32));

const [alice, bob] = await Promise.all([
  createSession({
    role: "initiator",
    identity: aliceIdentity,
    peerIdentityEd25519PublicKey: bobIdentity.ed25519PublicKey,
    channel: {
      channelId,
      localFingerprint: aliceFingerprint,
      remoteFingerprint: bobFingerprint,
    },
    transport: {
      send: aliceToBob.send,
      recv: bobToAlice.recv,
    },
    mode: "nopin",
    pqMode: "hybrid-mlkem768",
    crypto: cryptoOptions,
  }),
  createSession({
    role: "responder",
    identity: bobIdentity,
    peerIdentityEd25519PublicKey: aliceIdentity.ed25519PublicKey,
    channel: {
      channelId,
      localFingerprint: bobFingerprint,
      remoteFingerprint: aliceFingerprint,
    },
    transport: {
      send: bobToAlice.send,
      recv: aliceToBob.recv,
    },
    mode: "nopin",
    pqMode: "hybrid-mlkem768",
    crypto: cryptoOptions,
  }),
]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const envelope = await alice.encrypt(encoder.encode("hello"));
console.log(decoder.decode(await bob.decrypt(envelope)));

// serialize() returns a plaintext secret snapshot.
const snapshot = await alice.serialize();
await alice.destroy();
const restoredAlice = await restoreSession(snapshot, cryptoOptions);
snapshot.fill(0);

const reply = await bob.encrypt(encoder.encode("still synchronized"));
console.log(decoder.decode(await restoredAlice.decrypt(reply)));

await Promise.all([restoredAlice.destroy(), bob.destroy()]);
aliceIdentity.ed25519SecretKey.fill(0);
aliceIdentity.x25519SecretKey.fill(0);
bobIdentity.ed25519SecretKey.fill(0);
bobIdentity.x25519SecretKey.fill(0);
```

The repository version is
[`examples/standalone-e2ee.ts`](../examples/standalone-e2ee.ts)
and runs with:

```sh
bun run examples/standalone-e2ee.ts
```

## Transport contract

The entire handshake adapter is:

```ts
interface HandshakeTransport {
  send(bytes: Uint8Array): void | Promise<void>;
  recv(): Promise<Uint8Array>;
}
```

The application must provide one full-duplex transport with these semantics:

- reliable, ordered, message-delimited delivery for handshake byte arrays;
- every `send(bytes)` becomes one `recv()` value on the peer, without
  concatenation, splitting, mutation, or unrelated application frames;
- asynchronous send failures reject the returned promise; and
- closure, timeout, and cancellation reject pending operations rather than
  hanging forever.

TCP and WebSocket adapters therefore need explicit message framing and routing.
Run the initiator and responder calls concurrently. The roles, auth mode, exact
ML-KEM suite, channel ID, identities, and endpoint fingerprints must describe
the same session from opposite ends. There is no suite negotiation or fallback.

`HandshakeTransport` carries only handshake flights. After creation, the
application serializes the returned `EncryptedSessionMessage` structure over
its normal message transport. p2party intentionally does not prescribe an
outer CBOR/JSON/stream framing; preserve `protocolVersion`, `root`, frame
ordering, and every frame byte exactly.

### A binary envelope header

Do not pass `EncryptedSessionMessage` through naïve JSON: `Uint8Array` values
do not round-trip as bytes. One compact message-delimited codec is a 73-byte
header followed by the fixed-size frames:

```ts
import type { EncryptedSessionMessage } from "p2party/session";

import { PROTOCOL_VERSION, WIRE_CHUNK_FRAME_LEN } from "p2party/session";

const MAGIC = Uint8Array.of(0x50, 0x32, 0x50, 0x45); // "P2PE"
const ROOT_BYTES = 64;
const FRAME_BYTES = WIRE_CHUNK_FRAME_LEN; // 65,490
const HEADER_BYTES = MAGIC.length + 1 + ROOT_BYTES + 4;

export const encodeEnvelopeHeader = (
  message: EncryptedSessionMessage,
): Uint8Array => {
  if (message.protocolVersion !== PROTOCOL_VERSION)
    throw new Error("unsupported protocol");
  if (message.root.length !== ROOT_BYTES) throw new Error("invalid root");
  if (message.frames.length < 1 || message.frames.length > 0xffff_ffff)
    throw new Error("invalid frame count");
  if (message.frames.some((frame) => frame.length !== FRAME_BYTES))
    throw new Error("invalid frame length");

  const header = new Uint8Array(HEADER_BYTES);
  header.set(MAGIC, 0);
  header[MAGIC.length] = message.protocolVersion;
  header.set(message.root, MAGIC.length + 1);
  new DataView(header.buffer).setUint32(
    MAGIC.length + 1 + ROOT_BYTES,
    message.frames.length,
    false,
  );
  return header;
};

export const decodeEnvelopeHeader = (
  header: Uint8Array,
  maxFrames: number,
): { root: Uint8Array; frameCount: number } => {
  if (header.length !== HEADER_BYTES) throw new Error("invalid header length");
  if (MAGIC.some((byte, index) => header[index] !== byte))
    throw new Error("invalid envelope magic");
  if (header[MAGIC.length] !== PROTOCOL_VERSION)
    throw new Error("unsupported protocol");

  const frameCount = new DataView(
    header.buffer,
    header.byteOffset,
    header.byteLength,
  ).getUint32(MAGIC.length + 1 + ROOT_BYTES, false);
  if (frameCount < 1 || frameCount > maxFrames)
    throw new Error("frame count exceeds policy");

  return {
    root: header.slice(MAGIC.length + 1, MAGIC.length + 1 + ROOT_BYTES),
    frameCount,
  };
};
```

Send the header as one record, then each frame as one record. The receiver
must set `maxFrames` from its own message-size policy, require exactly
`frameCount` records of exactly 65,490 bytes, reject surplus or missing
records, and then call
`session.decrypt({ protocolVersion: PROTOCOL_VERSION, root, frames })`. A TCP
adapter still
needs an authenticated record type or length prefix around the header and
frames. This codec preserves bytes; it does not hide the number or timing of
records.

## Identity and channel binding

`generateSessionIdentity()` returns:

```ts
interface GeneratedSessionIdentity {
  ed25519PublicKey: Uint8Array; // 32 bytes
  ed25519SecretKey: Uint8Array; // 64 bytes
  x25519PublicKey: Uint8Array; // 32 bytes
  x25519SecretKey: Uint8Array; // 32 bytes
  x25519CrossSignature: Uint8Array; // 64 bytes
}
```

The critical naming rule is:

> `x25519SecretKey` is the long-term X25519 identity-DH secret. It is never the
> Ed25519 signing secret.

Ed25519 anchors the externally pinned identity and cross-signs the dedicated
X25519 public key. The interactive 3DH handshake proves possession of the
X25519 secret. Persist both secret keys with an OS keystore or equivalent, and
pin the peer's Ed25519 public key through a trusted directory, QR exchange, or
an explicit trust-on-first-use policy. Merely receiving that key over the same
untrusted connection is not authentication.

To migrate an existing Ed25519 identity, provide its matching 32-byte public
key and 64-byte secret key. p2party validates their consistency, generates a
fresh dedicated X25519 identity, and cross-signs it:

```ts
const identity = await generateSessionIdentity({
  wasmBinary,
  ed25519KeyPair: {
    publicKey: existingEd25519PublicKey,
    secretKey: existingEd25519SecretKey,
  },
});
```

Imported local identities are also checked before session creation: the
X25519 public and secret keys must match, and the 64-byte cross-signature must
verify under the 32-byte Ed25519 public key. The peer Ed25519 key supplied to
`createSession()` is exactly 32 bytes.

`SessionChannelBinding` contains:

```ts
interface SessionChannelBinding {
  channelId: Uint8Array;
  localFingerprint: Uint8Array; // exactly 32 bytes
  remoteFingerprint: Uint8Array; // exactly 32 bytes
}
```

Both peers use the same non-empty `channelId`. Their local and remote
fingerprints are reversed. For WebRTC these are SHA-256 DTLS certificate
fingerprints. A custom transport should derive equivalent 32-byte endpoint
bindings from its authenticated connection context. Random shared values, as
used by the single-process example, demonstrate the API but do not independently
authenticate a real network path.

## Contact signing algorithms

An application can pin an ML-DSA-65 or SLH-DSA-SHA2-192s fingerprint for either endpoint. Supply a native signer implementing the public `ContactSignatureProvider` interface. The browser build of `@p2party/ledger-client/crypto` implements it. This interface performs cryptography locally and makes no ledger requests.

Generate an independent signing key with `generateContactSigningKey(suite, provider)` and the X25519 agreement key with `generateSessionAgreementKey(crypto)`. Pass the agreement key as `identity` and set `contactAuthentication` to `{local: signingKey, peer: {suite, fingerprint}, provider}`. Send the suite and full 64-byte SHA-512 fingerprint through the authenticated invitation. The tagged PQ identity is 130 lowercase hexadecimal characters. Existing seeds still restore their signing keys under the new public identifier. A retired 66-character PQ identifier cannot authorize a login or transfer an earlier account. Keep the seed on the device. `restoreContactSigningKey(words, password, suite, provider)` derives a stable signing key for a named contact. A different suite gives a new fingerprint. Private groups should generate fresh keys.

Both endpoints commit to the ordered signing suites and fingerprints before key exchange. After the hybrid exchange, each selected signing key proves possession over an HMAC-SHA-512 value derived from the session secret, a fresh transcript binding and the signer's role. The SDK releases the ratchet only after all required proofs verify. A PQ endpoint uses a reserved zero static-signature field and requires its live signature. An Ed25519 endpoint verifies the existing static certificate. A transport carrying the optional proofs must accept an ordered message of 5,262 bytes for ML-DSA-65 or 16,273 bytes for SLH-DSA-SHA2-192s. Supply a receive deadline and close the transport on handshake failure. [NIST, FIPS 204 (2024)](https://doi.org/10.6028/NIST.FIPS.204) · [NIST, FIPS 205 (2024)](https://doi.org/10.6028/NIST.FIPS.205)

## Authentication and suite selection

No-PIN creation uses:

```ts
{
  mode: "nopin";
}
```

PIN creation uses:

```ts
{
  mode: "pin";
  pin: Uint8Array;
}
```

Both peers must provide the same non-empty PIN. The implementation copies
sensitive inputs it needs; the caller still owns and should wipe its original
buffer. PIN mode adds exact draft-21 CPace to interactive 3DH and the selected
ML-KEM secret.

`pqMode` is exactly one of `hybrid-mlkem512`, `hybrid-mlkem768`, or
`hybrid-mlkem1024`, and defaults to `hybrid-mlkem768`. Both peers choose the
same value out of band. A mismatch fails the transcript; it is never a request
to downgrade.

## Encrypt, decrypt, snapshot, destroy

A live session exposes:

```ts
interface SessionControlOutput {
  readonly frame: Uint8Array | null;
  readonly requiresPersistBeforeSend: boolean;
}

interface P2PartySession {
  readonly protocolVersion: 4;
  readonly pqMode: "hybrid-mlkem512" | "hybrid-mlkem768" | "hybrid-mlkem1024";
  readonly canEncrypt: boolean;
  /** Current authenticated PQ epoch; 0 before any healing exchange. */
  readonly pqEpoch: bigint;
  /** True while a sparse-PQ healing exchange blocks application traffic. */
  readonly healingInProgress: boolean;
  encrypt(plaintext: Uint8Array): Promise<EncryptedSessionMessage>;
  decrypt(message: EncryptedSessionMessage): Promise<Uint8Array>;
  prepareHealing(): Promise<SessionControlOutput>;
  acceptControlFrame(frame: Uint8Array): Promise<SessionControlOutput>;
  pendingControl(): Promise<Uint8Array | null>;
  serialize(): Promise<Uint8Array>;
  destroy(): Promise<void>;
}
```

Each encrypted envelope has one authenticated Merkle root and one or more
uniform protocol-v4 frames. Either role may send first, and simultaneous first
messages are supported. Ratchet state advances transactionally: a failed
decrypt does not commit the candidate receive state.

### Replays and duplicate deliveries

`decrypt()` returns each message at most once. The ratchet consumes a
message's key when `decrypt()` returns it, and the session wipes the key
before the call ends. A later call with the same envelope, or with its frames
reordered, is rejected and commits nothing:

- `SessionReplayError` when the message is on the current receiving chain or
  on one of the 256 most recently superseded receiving chains (each peer turn
  of the DH ratchet supersedes one).
- the ordinary authentication error for a message on an older superseded
  chain. The session no longer recognises that chain, but it holds no key that
  could open the message.

Out-of-order messages inside the bounded skip window still decrypt exactly
once each. The session holds at most 2,000 skipped keys and drops the oldest
first; a message whose skipped key was dropped also raises
`SessionReplayError`, because the session can no longer open it.

`SessionReplayError` therefore means only "this session cannot open this
envelope again". It does not prove that `decrypt()` ever returned the
message to your application: after a skipped-key eviction it never did. Do
not acknowledge the message, stop retransmitting it, or mark it delivered
because of this error. Use your own delivery record for that, and treat the
error as a frame to drop.

Check `error.name` rather than `instanceof`. The `p2party` and
`p2party/session` entry points are separate bundles, each with its own copy of
the class, so `instanceof` fails when the session came from the other entry
point. `name` is always `"SessionReplayError"`.

```ts
try {
  deliver(await session.decrypt(envelope));
} catch (error) {
  // Cannot be opened again; not proof of delivery. Drop the frame.
  if (error instanceof Error && error.name === "SessionReplayError") return;
  throw error;
}
```

Because `decrypt()` consumes the message, persist the plaintext (or act on
it) before you replace the stored snapshot with a newer `serialize()`. A
snapshot taken after `decrypt()` cannot open that message again.

## Sparse post-quantum healing

The bootstrap ML-KEM exchange protects the initial root. Healing periodically
re-runs it so a later post-quantum compromise cannot unwind an old session.
The session owns the state machine; the caller owns scheduling and transport.

The browser SDK separately coordinates queued scheduled producers with epoch
changes, persists per-recipient chunk receipts, and implements WebRTC pause and
CANCEL controls. Those transport/outbox services are not part of
`p2party/session`. A session integrator must coordinate its own pending output
and recovery when `pqEpoch` changes; the session does not selectively resend
previously returned frames or interpret cover receipt subtypes. See the
[wire format](wire-format.md#scheduled-control-cells--65490-bytes) for the browser
contract.

Control frames are the same 65,490-byte size as chunk frames, so the outer
framing MUST record which kind a record is — the session will reject a control
frame handed to `decrypt()` and vice versa.

**The persist-before-send contract.** Whenever any of the three methods returns
a `frame` with `requiresPersistBeforeSend`, persist `serialize()` _before_
putting that frame on the wire. Sending first and crashing before the write
forks the OFFER/ADVANCE/ACK sequence: the peer advances to an epoch this side
has no record of, and every later message fails to decrypt.

```ts
const emit = async (output: SessionControlOutput) => {
  if (!output.frame) return;
  // Order matters. Never move the send above the write.
  if (output.requiresPersistBeforeSend)
    await storeSnapshot(await session.serialize());
  await transport.sendControlFrame(output.frame);
};

// Inbound: route by your own record type, not by frame length.
await emit(await session.acceptControlFrame(frame));

// Outbound cadence — the caller decides. `prepareHealing()` returns a null
// frame when an exchange is not due or it is not this side's turn, so calling
// it on a timer or every N messages is safe and idempotent.
await emit(await session.prepareHealing());

// Retransmit a dropped flight without mutating state.
const retry = await session.pendingControl();
if (retry) await transport.sendControlFrame(retry);
```

While `healingInProgress` is true the session blocks application traffic:
`encrypt()` **throws** `session: sparse-PQ healing is in progress` rather than
queueing. An exchange is normally brief, so check `healingInProgress` before
offering a send, and treat the throw as retryable rather than as a lost
message.

`serialize()` waits for in-flight encryption and returns the current ratchet as
a plaintext secret blob. Before persistence:

1. encrypt it with authenticated encryption under a device-bound storage key;
2. bind it to the account, peer, room/channel, and suite in associated data;
3. add a monotonic version or equivalent rollback guard; and
4. replace the previous snapshot atomically.

Confidentiality without rollback protection is insufficient: restoring an old
ratchet can reuse state and violate forward-security assumptions. Never send a
snapshot to the peer, sync it through an unauthenticated store, log it, or
place it in browser storage as plaintext.

The snapshot keeps the replay record: for each of up to 256 superseded
receiving chains, the peer's 32-byte DH public key and the chain's message
count (40 bytes each, no key material). Its size does not grow with the
number of messages received in order in one direction. Alternating traffic
adds 40 bytes per superseded chain until the record holds 256 chains, then
stops growing.

`serialize()` writes snapshot format 5. `restoreSession()` also reads
format 4. Its stored receive keys all belong to messages that the earlier SDK
already returned, so restore records their identities in the replay
record, wipes the keys, and those messages stay rejected.

After `restoreSession(snapshot, cryptoOptions)`, wipe the caller's snapshot
buffer.
Call `destroy()` on replaced and shutdown sessions; after destruction,
`canEncrypt` is false. Wipe caller-owned identity secrets when their lifecycle
ends.

## WASM behavior

`SessionCryptoOptions` is:

```ts
interface SessionCryptoOptions {
  wasmBinary?: ArrayBuffer | Uint8Array;
}
```

Supplying bytes is the reproducible, offline-safe path. Resolve the exported
`p2party/libcrypto.wasm` package subpath or pin a self-hosted copy from the same
release.

Omitting `wasmBinary` does not always mean a network call. On Node and Bun the
loader reads this release's WASM from the installed package — the file next to
the bundle — and hashes it against the build-pinned SHA-512 before use, so an
offline or air-gapped install needs no configuration. It falls back to the
immutable versioned p2party CDN artifact, under the same SRI, only when that
read fails or the digest does not match. In a browser, where there is no
filesystem, the CDN fetch is the only path. An explicit `setWasmSourceUrl()` is
honoured everywhere, including on Node, in preference to the packaged copy.

See [Protocol-v4 security](protocol-v4-security.md) for the exact claims and
non-claims of the session this API constructs.
