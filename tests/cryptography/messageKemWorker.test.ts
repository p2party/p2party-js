import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import libcrypto from "../../src/cryptography/libcrypto";
import {
  acquireMessageHqc,
  messageKemPools,
  messageKemPoolSize,
} from "../../src/cryptography/messageKemWorker";
import { messageKemWorkerBytes } from "../../src/cryptography/messageKemWorkerBytes";
import { createHqc5Backend } from "../../src/cryptography/mlkem";
import { secureRandomUint32 } from "../../src/cryptography/random";
import * as session from "../../src/session";

import type { LibCrypto } from "../../src/cryptography/libcrypto";

// The browser path: the SDK bundle inlines the worker source, and the page
// has a window. Here the worker is built from source with Bun, and runs as a
// real thread.
const wasm = readFileSync(
  new URL("../../src/cryptography/libcrypto.wasm", import.meta.url),
);
let restore = (): void => {};
beforeAll(async () => {
  const built = await Bun.build({
    entrypoints: [
      fileURLToPath(
        new URL("../../src/cryptography/messageKem.worker.ts", import.meta.url),
      ),
    ],
    target: "browser",
    format: "iife",
  });
  if (!built.success) throw new AggregateError(built.logs, "worker build");
  const source = await built.outputs[0].text();
  const env = process.env.P2PARTY_KEM_WORKER_JS;
  const global = globalThis as { window?: unknown };
  const hadWindow = "window" in global;
  process.env.P2PARTY_KEM_WORKER_JS = source;
  if (!hadWindow) global.window = globalThis;
  restore = () => {
    if (env === undefined) delete process.env.P2PARTY_KEM_WORKER_JS;
    else process.env.P2PARTY_KEM_WORKER_JS = env;
    if (!hadWindow) delete global.window;
  };
});
afterAll(() => restore());

/** A module whose bytes the pool may hand to its workers. */
const moduleFromBytes = async (): Promise<LibCrypto> => {
  const bytes = Uint8Array.from(wasm).buffer;
  const module = (await libcrypto({
    wasmBinary: bytes,
    wasmMemory: new WebAssembly.Memory({ initial: 32, maximum: 32 }),
    getRandomValue: secureRandomUint32,
  })) as LibCrypto;
  messageKemWorkerBytes.set(module, bytes);
  return module;
};

const realCores = globalThis.navigator.hardwareConcurrency;

/** Pretend the machine has `cores` logical cores while `run` acquires. */
const withCores = async <T>(cores: number, run: () => Promise<T>) => {
  const descriptor = Object.getOwnPropertyDescriptor(
    globalThis.navigator,
    "hardwareConcurrency",
  );
  Object.defineProperty(globalThis.navigator, "hardwareConcurrency", {
    value: cores,
    configurable: true,
  });
  try {
    return await run();
  } finally {
    if (descriptor)
      Object.defineProperty(
        globalThis.navigator,
        "hardwareConcurrency",
        descriptor,
      );
    else
      delete (globalThis.navigator as { hardwareConcurrency?: number })
        .hardwareConcurrency;
  }
};

describe("HQC worker pool", () => {
  test("pool size is min(4, max(1, cores - 1))", async () => {
    for (const [cores, size] of [
      [1, 1],
      [2, 1],
      [3, 2],
      [5, 4],
      [16, 4],
    ])
      expect(await withCores(cores, async () => messageKemPoolSize())).toBe(
        size,
      );
  });

  test("four senders' decapsulations run in parallel, each sender in order", async () => {
    const module = await moduleFromBytes();
    const direct = createHqc5Backend(module);
    const senders = 4;
    const perSender = 8;
    const work = await Promise.all(
      Array.from({ length: senders * perSender }, async () => {
        const pair = await direct.generateKeyPair();
        return { pair, sealed: await direct.encapsulate(pair.publicKey) };
      }),
    );
    // Each sender opens its messages one at a time, as the callers' locks
    // do; the senders run concurrently.
    const measure = async (cores: number) => {
      const hqc = await withCores(cores, () => acquireMessageHqc(module));
      try {
        // Warm every worker the pool may start.
        await Promise.all(
          Array.from({ length: 8 }, () =>
            hqc.backend.decapsulate(
              work[0].sealed.ciphertext,
              work[0].pair.secretKey,
            ),
          ),
        );
        const started = performance.now();
        await Promise.all(
          Array.from({ length: senders }, async (_, sender) => {
            for (let k = 0; k < perSender; k++) {
              const { pair, sealed } = work[sender * perSender + k];
              const opened = await hqc.backend.decapsulate(
                sealed.ciphertext,
                pair.secretKey,
              );
              expect(opened.sharedSecret).toEqual(sealed.sharedSecret);
            }
          }),
        );
        const elapsed = performance.now() - started;
        const [pool] = messageKemPools();
        return { elapsed, workers: pool.answered.length, pool };
      } finally {
        hqc.release();
      }
    };
    const one = await measure(2);
    expect(one.workers).toBe(1);
    const four = await measure(5);
    expect(four.workers).toBe(4);
    expect(four.pool.answered.every((count) => count > 0)).toBe(true);
    // Released: no pool survives its last handle.
    expect(messageKemPools()).toEqual([]);
    const decapsulations = senders * perSender;
    console.log(
      `${String(senders)} senders x ${String(perSender)} HQC-5 decapsulations: ` +
        `1 worker ${one.elapsed.toFixed(0)} ms (${((1000 * decapsulations) / one.elapsed).toFixed(0)}/s), ` +
        `4 workers ${four.elapsed.toFixed(0)} ms (${((1000 * decapsulations) / four.elapsed).toFixed(0)}/s)`,
    );
    // Parallel speedup needs the cores; the pool shape is checked anyway.
    if (realCores >= 4) expect(four.elapsed).toBeLessThan(one.elapsed / 1.5);
  }, 60_000);

  test("offline group envelopes give every worker the passed bytes and never fetch", async () => {
    const fetchBefore = globalThis.fetch;
    let fetched = 0;
    globalThis.fetch = (async () => {
      fetched++;
      throw new Error("no network in this test");
    }) as unknown as typeof fetch;
    const created: Awaited<ReturnType<typeof session.createGroupEnvelopes>>[] =
      [];
    try {
      const text = new TextEncoder();
      const member = async (name: string) => {
        const keys = (await crypto.subtle.generateKey(
          { name: "Ed25519" },
          false,
          ["sign", "verify"],
        )) as CryptoKeyPair;
        const self = new Uint8Array(
          await crypto.subtle.digest("SHA-512", text.encode(name)),
        );
        const env = await withCores(5, () =>
          session.createGroupEnvelopes(
            {
              groupAnchor: new Uint8Array(64).fill(1),
              policyDigest: new Uint8Array(64).fill(2),
              self,
              sign: async (message) =>
                new Uint8Array(
                  await crypto.subtle.sign(
                    "Ed25519",
                    keys.privateKey,
                    Uint8Array.from(message),
                  ),
                ),
            },
            { wasmBinary: Uint8Array.from(wasm) },
          ),
        );
        created.push(env);
        const verify = (message: Uint8Array, signature: Uint8Array) =>
          crypto.subtle.verify(
            "Ed25519",
            keys.publicKey,
            Uint8Array.from(signature),
            Uint8Array.from(message),
          );
        return { self, env, verify };
      };
      const recipient = await member("recipient");
      const senders = await Promise.all(
        ["s1", "s2", "s3", "s4"].map((name) => member(name)),
      );
      for (const sender of senders) {
        const advert = await recipient.env.advertise(sender.self, 7);
        await sender.env.acceptAdvert(
          recipient.self,
          advert!,
          recipient.verify,
        );
      }
      const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
      const id = (sender: number, n: number) =>
        new Uint8Array(64).fill(16 * sender + n + 1);
      // Three messages from each sender, opened concurrently.
      const sealed = await Promise.all(
        senders.map(async (sender, s) => {
          const out = [];
          for (let n = 0; n < 3; n++)
            out.push(await sender.env.sealKey(id(s, n), [recipient.self]));
          return out;
        }),
      );
      await Promise.all(
        senders.flatMap((sender, s) =>
          sealed[s].map(async ({ key, capsules }, n) => {
            const body = await key.seal(0, Uint8Array.of(s, n));
            const opened = await recipient.env.openKey(
              sender.self,
              id(s, n),
              capsules.get(hex(recipient.self))!,
            );
            expect(await opened.open(0, body)).toEqual(Uint8Array.of(s, n));
          }),
        ),
      );
      const [pool] = messageKemPools();
      expect(pool.answered.length).toBe(4);
      // Every worker built its module from the passed bytes and did work.
      expect(pool.answered.every((count) => count > 0)).toBe(true);
      expect(fetched).toBe(0);
    } finally {
      globalThis.fetch = fetchBefore;
      for (const env of created) env.destroy();
    }
    expect(messageKemPools()).toEqual([]);
  }, 60_000);
});
