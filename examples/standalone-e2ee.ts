/**
 * Public standalone E2EE API — no WebRTC, signaling, IndexedDB, OPFS,
 * `window`, or `localStorage`.
 *
 * Run from this repository:
 *   bun run examples/standalone-e2ee.ts
 *
 * Installed package:
 *   import { createSession, generateSessionIdentity, restoreSession }
 *     from "p2party/session";
 *
 * The packaged copy detects the missing repository source tree and exercises
 * the installed public session entry point plus its release-matched WASM.
 */
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

import type { HandshakeTransport } from "../src/entries/session";

const sourceSessionUrl = new URL("../src/entries/session.ts", import.meta.url);
const installedSessionSpecifier: string = "p2party/session";
const { createSession, generateSessionIdentity, restoreSession } = existsSync(
  sourceSessionUrl,
)
  ? await import("../src/entries/session")
  : ((await import(
      installedSessionSpecifier
    )) as typeof import("../src/entries/session"));

const sourceWasmUrl = new URL("../src/crypto/libcrypto.wasm", import.meta.url);
const require = createRequire(import.meta.url);
const wasmFile = readFileSync(
  existsSync(sourceWasmUrl)
    ? sourceWasmUrl
    : require.resolve("p2party/libcrypto.wasm"),
);
const wasmBinary = wasmFile.buffer.slice(
  wasmFile.byteOffset,
  wasmFile.byteOffset + wasmFile.byteLength,
) as ArrayBuffer;
const cryptoOptions = { wasmBinary };

// One one-way byte pipe. Two pipes form the full-duplex transport that carries
// the triple-confirmation authenticated handshake; a network app sends these bytes over
// its own socket/channel instead.
const makeLink = () => {
  const queued: Uint8Array[] = [];
  const waiters: Array<(bytes: Uint8Array) => void> = [];
  return {
    send(bytes: Uint8Array): void {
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

const main = async () => {
  // Long-term identities. Persist these securely in a real application.
  const [aliceIdentity, bobIdentity] = await Promise.all([
    generateSessionIdentity(cryptoOptions),
    generateSessionIdentity(cryptoOptions),
  ]);

  const aliceToBob = makeLink();
  const bobToAlice = makeLink();
  const channelId = crypto.getRandomValues(new Uint8Array(16));
  const aliceFingerprint = crypto.getRandomValues(new Uint8Array(32));
  const bobFingerprint = crypto.getRandomValues(new Uint8Array(32));

  const transport = (
    send: (bytes: Uint8Array) => void,
    recv: () => Promise<Uint8Array>,
  ): HandshakeTransport => ({ send, recv });

  // Both peers run concurrently. `x25519SecretKey` is the identity DH secret;
  // the Ed25519 key anchors/cross-signs it and is never passed as idSelfSec.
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
      transport: transport(aliceToBob.send, bobToAlice.recv),
      mode: "nopin",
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
      transport: transport(bobToAlice.send, aliceToBob.recv),
      mode: "nopin",
      crypto: cryptoOptions,
    }),
  ]);
  console.log("handshake complete — protocol", alice.protocolVersion);
  if (!alice.canEncrypt || !bob.canEncrypt)
    throw new Error("both sessions must be ready to encrypt after handshake");

  // The envelope carries the Merkle root once alongside uniform chunk frames.
  // Produce both message-0 envelopes before either side decrypts: the handshake
  // primes both ratchet directions, so responder-first and simultaneous sends
  // need no application-level initiator-first ordering.
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const aliceMessage = encoder.encode("hello bob, from alice");
  const bobMessage = encoder.encode("hi alice, bob here");
  const [aliceEnvelope, bobEnvelope] = await Promise.all([
    alice.encrypt(aliceMessage),
    bob.encrypt(bobMessage),
  ]);
  const [receivedByBob, receivedByAlice] = await Promise.all([
    bob.decrypt(aliceEnvelope),
    alice.decrypt(bobEnvelope),
  ]);
  console.log("alice → bob:", decoder.decode(receivedByBob));
  console.log("bob → alice:", decoder.decode(receivedByAlice));

  // Snapshots are plaintext secrets: encrypt them at rest and protect against
  // rollback. Restoration needs no database and continues the same ratchet.
  const aliceSnapshot = await alice.serialize();
  const restoredAlice = await restoreSession(aliceSnapshot, cryptoOptions);
  await alice.destroy();

  const afterRestore = encoder.encode("still here after restore");
  const restoredMessage = await restoredAlice.decrypt(
    await bob.encrypt(afterRestore),
  );
  if (decoder.decode(restoredMessage) !== decoder.decode(afterRestore))
    throw new Error("restore round-trip mismatch");

  // Protocol-v4 sparse post-quantum healing over the store-free control API.
  // The persist-before-send contract: whenever a call returns a frame, the
  // caller must serialize() before delivering it so a crash cannot fork the
  // OFFER/ADVANCE/ACK sequence. Drive one exchange to reach epoch 1.
  for (let index = 0; index < 64; index += 1)
    await bob.decrypt(await restoredAlice.encrypt(encoder.encode(`m${index}`)));
  const offer = await restoredAlice.prepareHealing();
  if (offer.frame) {
    await restoredAlice.serialize();
    const advance = await bob.acceptControlFrame(offer.frame);
    if (!advance.frame) throw new Error("expected ADVANCE");
    await bob.serialize();
    const ack = await restoredAlice.acceptControlFrame(advance.frame);
    if (!ack.frame) throw new Error("expected ACK");
    await restoredAlice.serialize();
    await bob.acceptControlFrame(ack.frame);
    if (restoredAlice.pqEpoch !== 1n || bob.pqEpoch !== 1n)
      throw new Error("sparse-PQ healing did not reach epoch 1");
    const healed = encoder.encode("post-quantum healed");
    const healedRoundTrip = await bob.decrypt(
      await restoredAlice.encrypt(healed),
    );
    if (decoder.decode(healedRoundTrip) !== decoder.decode(healed))
      throw new Error("post-heal round-trip mismatch");
    console.log("sparse-PQ healing reached epoch:", String(bob.pqEpoch));
  }

  aliceIdentity.ed25519SecretKey.fill(0);
  aliceIdentity.x25519SecretKey.fill(0);
  bobIdentity.ed25519SecretKey.fill(0);
  bobIdentity.x25519SecretKey.fill(0);
  aliceSnapshot.fill(0);
  await Promise.all([restoredAlice.destroy(), bob.destroy()]);

  console.log(
    "\nOK — public createSession E2EE + restore verified (no browser).",
  );
};

main().catch((error) => {
  console.error("FAILED:", error);
  process.exit(1);
});
