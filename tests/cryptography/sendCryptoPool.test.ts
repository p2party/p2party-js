import { expect, test } from "bun:test";
import { SendCryptoPool } from "../../src/cryptography/sendCryptoPool";
import cryptoMemory from "../../src/cryptography/memory";
import { wasmLoader } from "../../src/cryptography/wasmLoader";

const signal = new AbortController().signal;

test("200 sequential sends reuse two clean memories, even when callers keep their handles", async () => {
  const memories: WebAssembly.Memory[] = [];
  const pool = new SendCryptoPool(1, () => {
    const memory = cryptoMemory.protocolV3Memory();
    memories.push(memory);
    return memory;
  });
  const first = await pool.acquire("room", signal);
  const view = new Uint8Array(first.encryption.wasmMemory.buffer);
  view.fill(0xa9, view.length - 64);
  first.release();
  expect(view.byteLength).toBe(0);
  expect(() => first.encryption._malloc(16)).toThrow();
  for (let i = 1; i < 200; i++) {
    const lease = await pool.acquire("room", signal);
    expect(
      new Uint8Array(lease.encryption.wasmMemory.buffer).slice(-64),
    ).toEqual(new Uint8Array(64));
    const ptr = lease.merkle._malloc(32);
    expect(ptr).toBeGreaterThan(0);
    lease.merkle._free(ptr);
    lease.release();
  }
  expect(memories).toHaveLength(2);
  for (const memory of memories)
    expect(new Uint8Array(memory.buffer).every((b) => b === 0)).toBe(true);
});

test("simultaneous sends respect the memory ceiling, rotate rooms, and cancel waiting work", async () => {
  let allocated = 0;
  const pool = new SendCryptoPool(1, () => {
    allocated++;
    return cryptoMemory.protocolV3Memory();
  });
  const first = await pool.acquire("initial", signal);
  const completed: string[] = [];
  async function send(room: string) {
    const lease = await pool.acquire(room, signal);
    completed.push(room);
    lease.release();
  }
  const jobs = Array.from({ length: 80 }, () => send("one"));
  jobs.push(send("two"));
  const controller = new AbortController();
  const cancelled = pool.acquire("removed", controller.signal);
  controller.abort();
  await expect(cancelled).rejects.toThrow();
  first.release();
  await Promise.all(jobs);
  expect(completed.slice(0, 3)).toEqual(["one", "two", "one"]);
  expect(completed).toHaveLength(81);
  expect(allocated).toBe(2);
});

test("an initialization failure wipes its slot and the next borrower gets a fresh native runtime", async () => {
  let fail = true;
  const pool = new SendCryptoPool(
    1,
    cryptoMemory.protocolV3Memory,
    async (memory) => {
      const bytes = new Uint8Array(memory.buffer);
      if (fail) {
        fail = false;
        bytes.fill(0xe5);
        throw new WebAssembly.RuntimeError("initialization failed");
      }
      expect(bytes.every((b) => b === 0)).toBe(true);
      return wasmLoader(memory);
    },
  );
  await expect(pool.acquire("room", signal)).rejects.toThrow(
    "initialization failed",
  );
  const healthy = await pool.acquire("room", signal);
  expect(healthy.encryption._crypto_init()).toBeGreaterThanOrEqual(0);
  healthy.release();
  healthy.release();
});
