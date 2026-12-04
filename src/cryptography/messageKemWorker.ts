import { messageKemWorkerBytes } from "./messageKemWorkerBytes";
import {
  createHqc5Backend,
  HQC_5_SUITE,
  makeKeyPair,
  makeEncapsulation,
  makeDecapsulation,
} from "./mlkem";
import type { LibCrypto } from "./libcrypto";

type Operation = "generate" | "encapsulate" | "decapsulate";
type Reply = { id: number; values?: Uint8Array[]; failed?: true };
type Outstanding = {
  resolve: (values: Uint8Array[]) => void;
  reject: (error: Error) => void;
};
type Pool = {
  worker: Worker;
  url: string;
  pending: Map<number, Outstanding>;
  references: number;
  sequence: number;
  dead: boolean;
};
const pools = new Map<string, Pool>();
const fingerprints = new WeakMap<ArrayBuffer, Promise<string>>();
function fingerprint(wasm: ArrayBuffer) {
  let known = fingerprints.get(wasm);
  if (!known) {
    known = crypto.subtle
      .digest("SHA-512", wasm)
      .then((bytes) =>
        Array.from(new Uint8Array(bytes), (n) =>
          n.toString(16).padStart(2, "0"),
        ).join(""),
      );
    fingerprints.set(wasm, known);
  }
  return known;
}
function stop(key: string, pool: Pool) {
  pool.dead = true;
  pool.worker.terminate();
  URL.revokeObjectURL(pool.url);
  if (pools.get(key) === pool) pools.delete(key);
  for (const entry of pool.pending.values())
    entry.reject(Error("Message KEM worker stopped"));
  pool.pending.clear();
}
function createPool(source: string, wasm: ArrayBuffer, key: string): Pool {
  const url = URL.createObjectURL(
    new Blob([source], { type: "text/javascript" }),
  );
  let worker: Worker;
  try {
    worker = new Worker(url, { name: "p2party-message-kem" });
  } catch (error) {
    URL.revokeObjectURL(url);
    throw error;
  }
  const pool: Pool = {
    worker,
    url,
    pending: new Map(),
    references: 0,
    sequence: 0,
    dead: false,
  };
  worker.onmessage = ({ data }: { data: Reply }) => {
    const entry = pool.pending.get(data.id);
    if (!entry) {
      for (const value of data.values ?? []) value.fill(0);
      return;
    }
    pool.pending.delete(data.id);
    if (data.failed || !data.values)
      entry.reject(Error("Message KEM operation failed"));
    else entry.resolve(data.values);
  };
  worker.onerror = () => stop(key, pool);
  worker.onmessageerror = () => stop(key, pool);
  try {
    worker.postMessage({ wasm });
  } catch (error) {
    stop(key, pool);
    throw error;
  }
  pools.set(key, pool);
  return pool;
}

/** One worker per actual binary serves all active rooms. It receives the
 * already-loaded WASM from this process, so enabling it contacts no operator. */
export async function acquireMessageHqc(module: LibCrypto) {
  const source =
    typeof process.env.P2PARTY_KEM_WORKER_JS === "string"
      ? process.env.P2PARTY_KEM_WORKER_JS
      : undefined;
  const bytes = messageKemWorkerBytes.get(module);
  if (
    typeof window === "undefined" ||
    typeof Worker === "undefined" ||
    !source ||
    !bytes
  )
    return { backend: createHqc5Backend(module), release: () => {} };
  const key = await fingerprint(bytes);
  const pool = pools.get(key) ?? createPool(source, bytes, key);
  pool.references++;
  let closed = false;
  async function run(op: Operation, ...borrowed: Uint8Array[]) {
    if (closed || pool.dead) throw Error("Message KEM worker closed");
    const id = ++pool.sequence;
    const args = borrowed.map((value) => Uint8Array.from(value));
    const reply = Promise.withResolvers<Uint8Array[]>();
    pool.pending.set(id, reply);
    try {
      pool.worker.postMessage(
        { id, op, args },
        args.map((arg) => arg.buffer),
      );
    } catch (error) {
      pool.pending.delete(id);
      for (const arg of args) if (arg.byteLength) arg.fill(0);
      throw error;
    }
    const values = await reply.promise;
    if (closed) {
      for (const value of values) value.fill(0);
      throw Error("Message KEM worker handle closed");
    }
    return values;
  }
  return {
    backend: {
      suite: HQC_5_SUITE,
      async generateKeyPair() {
        const [pub, sec] = await run("generate");
        return makeKeyPair(pub, sec);
      },
      async encapsulate(pub: Uint8Array) {
        const [ct, secret] = await run("encapsulate", pub);
        return makeEncapsulation(ct, secret);
      },
      async decapsulate(ct: Uint8Array, sec: Uint8Array) {
        const [secret] = await run("decapsulate", ct, sec);
        return makeDecapsulation(secret);
      },
    },
    release() {
      if (closed) return;
      closed = true;
      if (--pool.references === 0 && !pool.dead) stop(key, pool);
    },
  };
}
