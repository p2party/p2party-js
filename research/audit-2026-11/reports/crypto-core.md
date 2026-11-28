# p2party-js (v0.14.10) cryptographic-core audit — read-only

Scope covered: all of `src/cryptography/**` (TS + the hand-written C: pake_ratchet, ed25519, carrierAead, merkle, argon2, utils, mlkem wrappers; mlkem-native internals treated as upstream), `src/session.ts`, `src/handlers/{handleHandshake,handshakeCore,messageChunkCrypto,chunkFrame,ratchetPersist,receiveMessageKeyLifetime,handleReceiveMessage,handleOpenChannel,pqHealingRuntime,pqHealingFrame}.ts`, `src/db/ratchetWrap.ts` + worker, `src/roomPin{Vault,Attempts}.ts`, `src/roomInvite.ts`, `src/roomPolicy.ts`, and the four claims docs. I left `src/blindRendezvous/prototype` (other people's WIP) untouched. Scratch tests ran from the sandboxed crypto-audit dir; I re-ran each in isolation.

Key architectural fact that governs the whole DL inventory (verified by reading `handshakeCore.ts:617-634`, `pqMessageKey.ts:126-161`, `messageChunkCrypto.ts:246-281`, `session.ts:610-620`): **ML-KEM contributes to the INITIAL root AND to every message key, from epoch 0 onward** — not only to later healing epochs. The hybrid root `secret = HKDF(salt0, IKM = [identitySecret(3DH) ‖ mlKemShared] (+ CPace-ISK for PIN))`; the PQ-healing root is `HKDF(secret, binding)`; and every chunk key is `HKDF-Extract(salt = pqEpochRoot, IKM = classicalRatchetKey)`. Because the pqEpochRoot is the HMAC *salt/key* and is ML-KEM-derived, a passive DL adversary who recovers the classical half still cannot compute any message key. The combiner binds the KEM public key + ciphertext into both the HKDF `info` and the three key-confirmation MACs, and the suite is policy-pinned with no fallback, so the PQ part cannot be stripped/downgraded. **There is no post-quantum component in authentication**: identity = Ed25519 cross-sig + X25519 3DH + (PIN) ristretto CPace + HMAC-SHA512 confirmation. ML-KEM protects confidentiality, never authenticity.

---

## RANKED FINDINGS (10)

### 1. HIGH · security · `src/session.ts:669-722` + `src/handlers/messageChunkCrypto.ts:378-392`
**Store-free `Session.decrypt()` accepts full-message replays indefinitely.** On a per-message-key cache HIT the receive path returns the cached key and re-decrypts with no replay check (messageChunkCrypto.ts:379-392), and the session's `#adoptActiveReceiveKeys` (session.ts:719-722) adds every message's key to `activeReceiveKeys` and **never prunes or retires it** (the WebRTC path retires keys via `forgetCompletedReceiveMessageKey`; the session API has no equivalent). So any previously received `EncryptedSessionMessage` can be re-submitted and is accepted as authentic again.
Scenario: Alice→Bob "pay bob 10"; attacker records the frames and re-calls `bob.decrypt(sameMessage)` → delivered a second time; also survives a `serialize()`/`restoreSession()` round-trip.
Fix: in the session API, record consumed `(dhPub,N,epoch)` identities (or retire the active key after a message's chunk set is complete) and reject a HIT whose key was already fully consumed.
Evidence: **VERIFIED.** `bun test` scratch output: `first: pay bob 10 / second: ACCEPTED: pay bob 10 / after restore: ACCEPTED: pay bob 10`.

### 2. HIGH · reliability · `src/session.ts:719-722`, `src/handlers/pqHealingRuntime.ts:53,483-484,806-880`
**`activeReceiveKeys` grows unbounded in the session API and permanently bricks `serialize()` after 256 received messages.** The session never evicts active receive keys (the WebRTC path bounds them at 256 in `handleReceiveMessage.ts:143-155`; the session path does not), and the healing ACK/ADVANCE handlers reset `messagesSinceHealing` but never clear `activeReceiveKeys`. `writeActiveKeys` throws `too many active receive message keys` once the map exceeds `MAX_ACTIVE_RECEIVE_KEYS = 256` (pqHealingRuntime.ts:483-484), so `serialize()` throws forever after the 257th distinct received message — the session can still encrypt/decrypt but can never be snapshotted/persisted again (plus a slow unbounded RAM leak).
Scenario: a peer sends you 257 messages → your `serialize()` is permanently broken → session lost on reload. Remotely triggerable, permanent.
Fix: evict oldest active receive keys at the 256 cap in the session decrypt path (mirror handleReceiveMessage), and retire a message's key once complete.
Evidence: **VERIFIED.** Scratch output: snapshot grew 477→26889 bytes over 256 msgs, then `serialize() first failed after message 257 -> pqHealingRuntime: too many active receive message keys`; `message #1 replay after 257 messages: ACCEPTED`.

### 3. MEDIUM · reliability(DoS)/efficiency · `src/db/ratchetWrap.ts` (`canonicalRatchetAad` ~258-270, called per field in `wrapRatchetSession` 600-690)
**At-rest ratchet wrap is O(N²) in the skipped-key count.** Each of N skipped keys is wrapped as its own AES-GCM envelope, and `canonicalRatchetAad` re-serializes the full skipped-key list for every field's AAD. At the `MAX_SKIP_SESSION = 2000` ceiling a single persist takes seconds, and the receive path persists on every message advance. An authenticated peer who keeps the skipped map near 2000 (a few DH-step gaps of ~512 each, `ratchet.ts:229-258`) inflicts ~3 s of CPU per received message on the victim.
Fix: fold the whole skipped-key list into one AAD computed once (or one combined envelope), not per-field × per-key.
Evidence: **VERIFIED.** `wrapRatchetSession` timing: skipped=0 →1.0 ms, 250→39 ms, 500→169 ms, 1000→775 ms, 2000→**3367 ms**.

### 4. MEDIUM · security/reliability · `src/roomPinAttempts.ts:11,25-45,91-98` + `src/handlers/handleOpenChannel.ts:880,988,1037`
**Online PIN guessing is bounded only by an in-memory room aggregate, and that aggregate is a room-wide lockout.** The durable per-identity backoff is keyed by `(roomId, peerPublicKey)` = the *remote* Ed25519 key, which an attacker rotates freely → 3 free guesses per fresh identity, unlimited identities. The only real brake is `MAX_ROOM_PIN_FAILURES_PER_WINDOW = 30` per 5 min, which is (a) in-memory only (`roomFailureWindows` Map — resets on the victim's reload/tab-close) and (b) room-wide: once 30 failures accrue, `assertRoomPinAggregateAllowed` throws for the *next handshake with any peer*, so one malicious peer locks every honest joiner out of the room for 5 minutes. Successful handshakes call `clearPinAttempts(roomId, peerPublicKey)` which does **not** clear the room aggregate (only the `peerIdentity===undefined` branch does, roomPinAttempts.ts:95-96), so honest traffic never relieves the lockout.
Fix: make the room aggregate durable, count distinct source identities toward a per-victim (not room-wide) limit so one attacker can't lock out others, and/or require a per-attempt proof-of-work.
Evidence: **READ.**

### 5. MEDIUM · efficiency · `src/handlers/messageChunkCrypto.ts:246-281` (sealChunk) + `src/handlers/handleSendMessage.ts:353,1316`
**The PQ key combiner is recomputed per chunk though its output is identical for every chunk of a logical message.** `sealChunk` calls `combinePqMessageKey` (2× HKDF-SHA512 = 4 HMAC-SHA512, each with its own WASM malloc/copy) on every chunk, but all inputs (messageKey, pqContext, header) are constant across a message's chunks. For a large file (thousands of chunks, plus retransmit rounds) this is thousands of redundant key derivations on the send hot path. (Minor adjacent churn: `aeadSeal` does 5 mallocs + 2 full-cell copies per chunk, `receiveWithKey` mallocs 64 KiB + 65 KB and `Uint8Array.from`-copies per chunk.)
Fix: derive the combined key once per message (per ratchet step) and pass it to all chunk seals.
Evidence: **READ.**

### 6. LOW-MEDIUM · security · `src/cryptography/wasmLoader.ts:32-41,97-113`
**WASM integrity falls back to `fetch(url,{integrity})`, which some non-browser runtimes ignore.** Node/Bun normally use `readLocalWasm` (manual SHA-384, wasmLoader.ts:73-95), but that path is skipped when `setWasmSourceUrl()` pins a source (`!wasmSourcePinned` becomes false, line 111), leaving `fetchWasm` as the only check. Browsers enforce SRI; Bun does not honor the `integrity` option.
Scenario: a Bun/Node integrator that calls `setWasmSourceUrl(httpSource)` under Bun loads attacker-substituted WASM without detection.
Fix: always hash the fetched bytes against the pinned SHA-384 in JS (don't rely on `fetch`'s `integrity`), on every runtime.
Evidence: **VERIFIED (runtime behavior)** + **READ (reachability).** Loopback-only test: `bun 1.4.4 -> fetch with WRONG-CONTENT integrity RESOLVED, ok=true (integrity NOT enforced)`; `node v24.11.1 -> fetch rejected: integrity mismatch`.

### 7. LOW · doc-overclaim · `docs/protocol-v4-security.md:143`
"replay/tamper rejection within the ratchet and transfer protocols" — true for the WebRTC transfer path (storage dedup + key retirement) but **false for the shipped store-free `Session` API**, which has no cross-message replay rejection (finding #1). README.md:630 only claims out-of-order tolerance, which is accurate; the security-doc sentence over-generalizes to the ratchet API.
Evidence: **VERIFIED** (via #1).

### 8. LOW · doc-overclaim · `docs/protocol-v4-security.md:141-142`
"forward evolution and post-compromise recovery from later uncompromised classical DH ratchet turns." Against a DL/quantum adversary the classical X25519 DH ratchet provides **no** post-compromise recovery; PCS against such an adversary comes only from sparse ML-KEM healing, which fires at most every 64 messages / 24 h (`pqHealingRuntime.ts:59-60`). The wording is literally hedged ("classical DH ratchet turns") but a reader may infer quantum-safe PCS. Suggest stating that between healing epochs PCS is classical-only.
Evidence: **READ.**

### 9. LOW · security(latent) · `src/handlers/messageChunkCrypto.ts:366-370` + `src/handlers/handleReceiveMessage.ts:116-119`
**Context-free decrypt fallback would protect a chunk with the raw classical key only.** When no PQ resolver is supplied and `pqEpoch===0`, decrypt uses the un-combined classical ratchet key (DL-readable). This requires `pqHealingState` to be absent while `ratchetState` is present; they are installed atomically in `persistAndActivateEdgeCrypto` (handleHandshake.ts:393-401), so it is not reachable in production — but it is a footgun if that invariant is ever broken, and the "bare-Map fallback" comment invites it.
Fix: make the production receive path refuse to decrypt without an installed PQ runtime (assert rather than silently fall back).
Evidence: **READ.**

### 10. LOW · doc-imprecision · `docs/protocol-v4-security.md:63` / `docs/wire-format.md:36,40`
"The 69-byte clear header is authenticated as AAD, excluding the fresh random nonce" (69 − 12 = 57, so it's the 57-byte header slice), and the diagrams label AAD as 57 bytes without noting that the 64-byte Merkle root is **also** AEAD AAD (C AAD = root(64) ‖ header(57) = 121 bytes, `pake_ratchet.c:126-142`). Harmless but imprecise; a re-implementer reading only the doc would omit the root from AAD.
Evidence: **READ.**

---

## DISCRETE-LOG-BREAK INVENTORY (adversary: breaks X25519/Ed25519/ristretto255; cannot break ML-KEM/SHA-2/SHA-3/BLAKE2/HKDF/Argon2id/ChaCha20-Poly1305)

| Property | Passive DL adversary (recorded traffic) | Active DL adversary (real-time) | Evidence |
|---|---|---|---|
| Confidentiality of recorded past traffic | **Safe.** Every message key = HKDF(salt=ML-KEM-derived pqRoot, ikm=classicalKey); pqRoot needs ML-KEM ss, which it can't get. Cannot read. | n/a (active only, below) | handshakeCore.ts:617-634,665-671; pqMessageKey.ts:126-161 |
| Confidentiality going forward | **Safe** until a state compromise; message keys stay ML-KEM-gated. | **Breaks confidentiality of sessions it MITMs** (no-PIN): it runs its own ML-KEM exchange with each side, so it knows both ss. PIN rooms resist up to online guessing. | handshakeCore.ts:514-540,595-634 |
| Peer authentication / MITM resistance | n/a | **Broken (no-PIN): full silent MITM** — Ed25519 cross-sig, X25519 3DH forgeable. **PIN rooms: resist, reduce to one online guess per handshake** (CPace). No PQ in auth at all. | handshakeCore.ts:504-512,547-608; identityCrossSig.ts; x3dh.ts |
| Identity binding & cross-signatures | **Forgeable** (Ed25519 sig over X25519 pub is DL-breakable); a recorded cross-sig can be re-minted for any key. | **Forgeable** — impersonate any identity. | identityCrossSig.ts:18-33; ed25519.c:33-39 |
| PIN-authenticated rooms | **Safe from offline dictionary** — the confirmation MAC key also depends on ML-KEM ss, so guesses can't be tested offline even with a DL oracle. | **Online guessing only** (one guess per CPace run), weakly rate-limited (finding #4). | cpace.ts:242-349; handshakeCore.ts:595-608,685-712 |
| Post-compromise healing | **Safe** (ML-KEM OFFER/ADVANCE/ACK) between its sparse firings; classical ratchet turns give none. | PQ healing frames are keyed off the PQ root (ML-KEM), so an active DL adversary cannot inject a valid epoch advance — but it already owns any session it MITMed at bootstrap. | pqHealingFrame.ts:1-120; pqHealingRuntime.ts:751-890 |
| Mnemonic identity backup | **Safe** (seed = argon2id over the phrase; not DL). | The restored identity is an Ed25519 key, which the adversary can forge regardless — backup gives no authenticity against DL. | mnemonic.ts:380-420; argon2.c:3-14 |

Bottom line: **ML-KEM gives real harvest-now-decrypt-later confidentiality (initial root + every message key), but zero authentication**; an active DL adversary fully MITMs no-PIN rooms and is slowed only to online guessing in PIN rooms. This is broadly consistent with the docs' "no-PIN not defended / PIN defended" framing; the docs do not spell out that the defense degrades to online guessing under a DL adversary, nor that PCS is classical-only between healing epochs (findings #4, #8).

---

## CHECKED AND FOUND SOUND
- **AEAD nonce uniqueness**: fresh random 96-bit nonce per chunk (`messageChunkCrypto.ts:96-100`); receive rejects duplicate nonces within a message (session.ts:661-667). Restore, crash-between-use-and-persist (write-ahead `mutateRatchetDurably`, ratchetPersist.ts:303-385), and two-tab shared state do **not** cause nonce/key reuse breaking ChaCha20-Poly1305 (random nonces, not counter-derived; the rejected `nonce=chunkIndex` design is gone). Two-tab concurrent send can fork the ratchet (reliability, a documented rollback-guard limit) but is AEAD-safe.
- **HKDF domain separation**: every label distinct and versioned (handshakeCore.ts:105-145; ratchet.ts:17-19; pqMessageKey.ts:30; pqHealingFrame.ts:58). no-PIN vs PIN combiner uses distinct domains so variable-length IKM layouts can't collide.
- **Transcript binding**: channel-input binds channelId ‖ both Ed25519 ids ‖ both DTLS fingerprints ‖ PQ tag; the three chained MACs cover full HELLO transcript + both ratchet DH pubs + KEM pk/ct (incl. canonical all-zero fields) + channelInput; policy hash folded into channelId. DTLS fingerprint re-verified post-connect (handleHandshake.ts:73-162), fail-closed where the browser reports certs.
- **Clone-rollback on receive**: `ratchetDecrypt` mutates a clone; committed only if AEAD authenticates (messageChunkCrypto.ts:341-431) — a replayed/old-chain header cannot desync live state.
- **Constant-time MAC/secret comparisons**: `uint8ArraysAreEqual` (uint8array.ts:32-50), `bytesEqual` in ratchet.ts/pqHealingRuntime/pqHealingFrame/ratchetWrap all XOR-accumulate. memcmp in merkle.c is over public hashes only.
- **Merkle hardening**: leaf/node domain separation + odd-node promotion + proof-length bounds (merkle.c, utils.h:18-22, receive_message_with_key proof check pake_ratchet.c:147-171).
- **C boundary bounds**: `receive_message_with_key` reads fixed MESSAGE_LEN into a MESSAGE_LEN buffer, tail zeroed; proofLen gated `% (hash+1)==0 && ≤ PROOF_LEN`; fips202 wrappers bound lengths + overlap-check. Snapshot/checkpoint decoders bound every length (session.ts:930-1076, pqHealingRuntime ByteReader).
- **Room invite / policy / capability codecs**: canonical base64url (rejects non-canonical final sextet), word checksum, fixed-width policy with reserved-zero + exact-shape validation, immutable-policy admission.
- **RNG**: WebCrypto everywhere; ML-KEM/handshake entropy injected from JS (no second WASM RNG path); `fillRandomBytesInto` copes with resizable-memory views and wipes temporaries.
- **Zeroization**: pervasive `zeroFree`/`.fill(0)` on WASM scratch and JS secrets, including error paths (handshakeCore try/finally, ratchet wipe, pqHealing destroy). (mlkem-native uses a volatile `mlk_zeroize`.)
- **PQ healing crash-safety**: persist-before-dispatch, ADVANCE embeds full OFFER (fork-detectable), epoch/direction/counter-bound control AEAD, traffic blocked while in flight, duplicate-frame cache for idempotent retransmit, checkpoint coherence validation on restore.
- **Argon2id**: mnemonic entropy is 128–512 bits so INTERACTIVE params (2 ops / 64 MiB) are adequate for the mnemonic path; one-way (no reversible export), KAT-pinned.

## NOT EXAMINED (or only skimmed)
- `vendor/mlkem-native` internals (per scope — treated as upstream; only the thin C wrappers and size asserts were read).
- `src/cryptography/{hpke,hpkeSuite,hybridKem,hybridKemSuite,coverCell,carrierAead.ts}` beyond interfaces — these serve the blind-rendezvous/carrier profile, which is out of the protocol-v4 message path and largely unshipped.
- `coverRuntime/coverScheduler/coverEdge/coverTransfer` and `pqHealingOrchestrator` timing/scheduling logic (scheduled-cover traffic analysis, lane timing) beyond how they gate healing — these are the metadata-privacy mechanisms, not the confidentiality/authentication core.
- Full `handleSendMessage.ts`/`handleWebSocketMessage.ts`/`handleConnectToPeer.ts` transport state machines (read only the crypto-relevant seams).
- IndexedDB schema/migration correctness and the OPFS receive-write path (prior-review territory, non-crypto).
- `mlKemPublicKeyHasCanonicalEncoding` is **not** called in the handshake encaps path (handshakeCore.ts:517-520) — FIPS 203 §7.2 pk modulus check skipped; judged non-exploitable (a malicious encaps key only harms its own supplier), so not listed as a finding, but worth a one-line note.

All scratch artifacts are under `<scratch>/crypto-audit/`. No repo files were modified.