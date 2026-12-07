// Run with Node 26 after npm run build, or copy into an npm consumer.
import assert from "node:assert/strict";
import { cpus } from "node:os";
import { performance } from "node:perf_hooks";
import process from "node:process";
import {
  acquireMessageHqc,
  bytesEqual,
  createMlKemBackend,
  createMlKem768X25519Backend,
  getMlKemSuite,
  wasmLoader,
} from "@p2party/crypto";
import { readBoundedBody } from "@p2party/net";
import { BASE64URL, fromBase64Url } from "@p2party/protocol";
import { decodeCanonicalStrict, encodeCanonical } from "@p2party/rendezvous";
import { createSession, generateSessionIdentity } from "@p2party/session";
import { prepareNewWallet, restoreWallet } from "@p2party/wallet/core";

console.log(
  JSON.stringify({
    node: process.version,
    os: process.platform,
    arch: process.arch,
    cpu: cpus()[0]?.model,
  }),
);
// Time one operation at a time. Verification and cleanup run after each sample.
async function measure(name, operation, check, samples = 50, batch = 1) {
  const values = [];
  for (let i = -5; i < samples; i++) {
    const start = performance.now();
    let result;
    for (let j = 0; j < batch; j++) result = await operation();
    const ms = (performance.now() - start) / batch;
    await check(result);
    if (i >= 0) values.push(ms);
  }
  values.sort((a, b) => a - b);
  const msAt = (fraction) =>
    Number(values[Math.ceil(values.length * fraction) - 1].toFixed(4));
  console.log(
    JSON.stringify({
      name,
      samples,
      batch,
      p50ms: msAt(0.5),
      p95ms: msAt(0.95),
    }),
  );
}

const wasm = await wasmLoader(
  new WebAssembly.Memory({ initial: 32, maximum: 32 }),
);
async function benchmarkKem(label, kem) {
  const key = await kem.generateKeyPair();
  const packet = await kem.encapsulate(key.publicKey);
  try {
    await measure(
      label + " key generation",
      () => kem.generateKeyPair(),
      (pair) => pair.destroy(),
    );
    await measure(
      label + " encapsulation",
      () => kem.encapsulate(key.publicKey),
      (result) => result.destroy(),
    );
    await measure(
      label + " decapsulation",
      () => kem.decapsulate(packet.ciphertext, key.secretKey),
      (result) => {
        try {
          assert.ok(bytesEqual(result.sharedSecret, packet.sharedSecret));
        } finally {
          result.destroy();
        }
      },
    );
  } finally {
    packet.destroy();
    key.destroy();
  }
}
await benchmarkKem("ML-KEM-768", createMlKemBackend(wasm, getMlKemSuite(768)));
await benchmarkKem("ML-KEM-768 + X25519", createMlKem768X25519Backend(wasm));
const hqc = await acquireMessageHqc(wasm);
try {
  await benchmarkKem("HQC-5", hqc.backend);
} finally {
  hqc.release();
}

const identities = await Promise.all([
  generateSessionIdentity(),
  generateSessionIdentity(),
]);
function pipe() {
  let controller;
  const reader = new ReadableStream({
    start(c) {
      controller = c;
    },
  }).getReader();
  return {
    send: (bytes) => controller.enqueue(bytes.slice()),
    recv: async () => (await reader.read()).value,
  };
}
async function connect() {
  const pipes = [pipe(), pipe()];
  const fingerprints = identities.map(() =>
    crypto.getRandomValues(new Uint8Array(32)),
  );
  const channelId = crypto.getRandomValues(new Uint8Array(16));
  return Promise.all(
    identities.map((identity, i) =>
      createSession({
        role: i === 0 ? "initiator" : "responder",
        identity,
        peerIdentityEd25519PublicKey: identities[1 - i].ed25519PublicKey,
        channel: {
          channelId,
          localFingerprint: fingerprints[i],
          remoteFingerprint: fingerprints[1 - i],
        },
        transport: { send: pipes[i].send, recv: pipes[1 - i].recv },
        mode: "nopin",
      }),
    ),
  );
}
const close = (sessions) =>
  Promise.all(sessions.map((session) => session.destroy()));
await measure(
  "Two-peer authenticated handshake, memory queues",
  connect,
  close,
);
const sessions = await connect();
const message = crypto.getRandomValues(new Uint8Array(1024));
try {
  await measure(
    "Encrypt and decrypt 1 KiB, established session",
    async () => sessions[1].decrypt(await sessions[0].encrypt(message)),
    (result) => assert.ok(bytesEqual(result, message)),
  );
} finally {
  await close(sessions);
}

const encoded = message.toBase64(BASE64URL);
await measure(
  "Strict base64url decode, 1 KiB",
  () => fromBase64Url(encoded),
  (result) => assert.ok(bytesEqual(result, message)),
  50,
  100,
);
const body = new Uint8Array(65536);
await measure(
  "Read bounded 64 KiB response, in memory",
  () => readBoundedBody(new Response(body), body.length),
  (result) => assert.equal(result.byteLength, body.length),
);
const schema = {
  kind: "record",
  name: "Revision",
  fields: [{ name: "number", type: { kind: "u32" } }],
};
const revision = { number: 17 };
await measure(
  "Canonical encode and strict decode, one uint32 field",
  () => decodeCanonicalStrict(schema, encodeCanonical(schema, revision)),
  (result) => assert.equal(result.number, 17),
  50,
  100,
);
const rules = { retiredReceives: [], retiredSignatures: [] };
const kit = await prepareNewWallet(1, rules);
try {
  const code = kit.getRecoveryCode();
  await measure(
    "Restore an encrypted one-account testnet backup",
    () => restoreWallet(kit.archive, code, rules),
    (wallet) => {
      assert.equal(wallet.accounts.length, 1);
      wallet.lock();
    },
    20,
  );
} finally {
  kit.cancel();
}
