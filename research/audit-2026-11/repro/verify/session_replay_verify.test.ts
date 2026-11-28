import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";

const REPO = "";
const { createSession, generateSessionIdentity, restoreSession } = await import(
  `${REPO}/src/session.ts`
);

const wasmFile = readFileSync(`${REPO}/src/cryptography/libcrypto.wasm`);
const wasmBinary = wasmFile.buffer.slice(
  wasmFile.byteOffset,
  wasmFile.byteOffset + wasmFile.byteLength,
) as ArrayBuffer;
const cryptoOptions = { wasmBinary };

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
      if (bytes) return Promise.resolve(bytes);
      return new Promise((resolve) => waiters.push(resolve));
    },
  };
};

const createPair = async () => {
  const [a, b] = await Promise.all([
    generateSessionIdentity(cryptoOptions),
    generateSessionIdentity(cryptoOptions),
  ]);
  const ab = makeLink();
  const ba = makeLink();
  const channelId = new Uint8Array(16).fill(0x41);
  const fa = new Uint8Array(32).fill(0xa1);
  const fb = new Uint8Array(32).fill(0xb2);
  const [alice, bob] = await Promise.all([
    createSession({
      role: "initiator",
      identity: a,
      peerIdentityEd25519PublicKey: b.ed25519PublicKey,
      transport: { send: ab.send, recv: ba.recv },
      channel: { channelId, localFingerprint: fa, remoteFingerprint: fb },
      crypto: cryptoOptions,
      mode: "nopin",
    }),
    createSession({
      role: "responder",
      identity: b,
      peerIdentityEd25519PublicKey: a.ed25519PublicKey,
      transport: { send: ba.send, recv: ab.recv },
      channel: { channelId, localFingerprint: fb, remoteFingerprint: fa },
      crypto: cryptoOptions,
      mode: "nopin",
    }),
  ]);
  return { alice, bob };
};

test("A: replayed EncryptedSessionMessage is accepted a second time", async () => {
  const { alice, bob } = await createPair();
  const msg = await alice.encrypt(new TextEncoder().encode("pay bob 10"));
  const first = await bob.decrypt(msg);
  let secondOutcome: string;
  try {
    const second = await bob.decrypt(msg);
    secondOutcome = `ACCEPTED: ${new TextDecoder().decode(second)}`;
  } catch (e) {
    secondOutcome = `REJECTED: ${(e as Error).message}`;
  }
  console.log("first :", new TextDecoder().decode(first));
  console.log("second:", secondOutcome);
  // also after a snapshot/restore round trip
  const restored = await restoreSession(await bob.serialize(), cryptoOptions);
  let third: string;
  try {
    third = `ACCEPTED: ${new TextDecoder().decode(await restored.decrypt(msg))}`;
  } catch (e) {
    third = `REJECTED: ${(e as Error).message}`;
  }
  console.log("after restore:", third);
  expect(true).toBe(true);
});

test("B: received-message keys accumulate; snapshot grows and then serialize() fails", async () => {
  const { alice, bob } = await createPair();
  const sizes: Array<[number, number]> = [];
  let failedAt = -1;
  let failure = "";
  const kept: any[] = [];
  for (let i = 1; i <= 300; i++) {
    const msg = await alice.encrypt(new Uint8Array([i & 0xff]));
    if (i === 1) kept.push(msg);
    await bob.decrypt(msg);
    try {
      const snap = await bob.serialize();
      if (i === 1 || i === 2 || i === 10 || i === 63 || i % 64 === 0 || i === 256)
        sizes.push([i, snap.length]);
    } catch (e) {
      failedAt = i;
      failure = (e as Error).message;
      break;
    }
  }
  console.log("snapshot sizes [messagesReceived, bytes]:", JSON.stringify(sizes));
  console.log("serialize() first failed after message", failedAt, "->", failure);
  console.log("bob.healingInProgress:", bob.healingInProgress, "pqEpoch:", String(bob.pqEpoch));
  // message #1 still replayable hundreds of messages later?
  try {
    const again = await bob.decrypt(kept[0]);
    console.log("message #1 replay after", failedAt, "messages: ACCEPTED", again.length, "byte(s)");
  } catch (e) {
    console.log("message #1 replay: REJECTED:", (e as Error).message);
  }
  expect(true).toBe(true);
});

test("C (coordinator): bidirectional ping-pong, 300 rounds", async () => {
  const { alice, bob } = await createPair();
  let failedAt = -1, failure = "", who = "";
  const first = await alice.encrypt(new TextEncoder().encode("round-1"));
  await bob.decrypt(first);
  for (let i = 1; i <= 300 && failedAt < 0; i++) {
    const back = await bob.encrypt(new Uint8Array([i & 0xff]));
    await alice.decrypt(back);
    const fwd = await alice.encrypt(new Uint8Array([i & 0xff]));
    await bob.decrypt(fwd);
    for (const [name, s] of [["alice", alice], ["bob", bob]] as const) {
      try { await s.serialize(); } catch (e) { failedAt = i; failure = (e as Error).message; who = name; break; }
    }
  }
  console.log("ping-pong: serialize() failed at round", failedAt, who, "->", failure);
  console.log("ping-pong: bob pqEpoch", String(bob.pqEpoch), "healingInProgress", bob.healingInProgress);
  let replay: string;
  try { replay = "ACCEPTED " + new TextDecoder().decode(await bob.decrypt(first)); }
  catch (e) { replay = "REJECTED: " + (e as Error).message; }
  console.log("ping-pong: replay of round-1 message after the conversation:", replay);
  expect(true).toBe(true);
});
