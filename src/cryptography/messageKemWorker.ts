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
/** One worker of a pool, with the requests it has not answered. */
type Lane = {
  worker: Worker;
  pending: Map<number, Outstanding>;
  /** Answered requests, for diagnostics. */
  answered: number;
};
type Pool = {
  lanes: Lane[];
  /** The most lanes this pool grows to. */
  size: number;
  url: string;
  wasm: ArrayBuffer;
  key: string;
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

/** Up to four workers, leaving one core to the page: min(4, max(1, cores - 1)). */
export const messageKemPoolSize = (): number => {
  const cores = globalThis.navigator?.hardwareConcurrency;
  return Math.min(
    4,
    Math.max(
      1,
      (typeof cores === "number" && Number.isFinite(cores) ? cores : 2) - 1,
    ),
  );
};

function stop(pool: Pool) {
  pool.dead = true;
  for (const lane of pool.lanes) lane.worker.terminate();
  URL.revokeObjectURL(pool.url);
  if (pools.get(pool.key) === pool) pools.delete(pool.key);
  for (const lane of pool.lanes) {
    for (const entry of lane.pending.values())
      entry.reject(Error("Message KEM worker stopped"));
    lane.pending.clear();
  }
}

/** Every worker gets the same bytes the caller loaded; none fetches. */
function addLane(pool: Pool): Lane {
  const worker = new Worker(pool.url, { name: "p2party-message-kem" });
  const lane: Lane = { worker, pending: new Map(), answered: 0 };
  worker.onmessage = ({ data }: { data: Reply }) => {
    const entry = lane.pending.get(data.id);
    if (!entry) {
      for (const value of data.values ?? []) value.fill(0);
      return;
    }
    lane.pending.delete(data.id);
    lane.answered++;
    if (data.failed || !data.values)
      entry.reject(Error("Message KEM operation failed"));
    else entry.resolve(data.values);
  };
  worker.onerror = () => stop(pool);
  worker.onmessageerror = () => stop(pool);
  pool.lanes.push(lane);
  try {
    worker.postMessage({ wasm: pool.wasm });
  } catch (error) {
    stop(pool);
    throw error;
  }
  return lane;
}

function createPool(source: string, wasm: ArrayBuffer, key: string): Pool {
  const url = URL.createObjectURL(
    new Blob([source], { type: "text/javascript" }),
  );
  const pool: Pool = {
    lanes: [],
    size: messageKemPoolSize(),
    url,
    wasm,
    key,
    references: 0,
    sequence: 0,
    dead: false,
  };
  try {
    addLane(pool);
  } catch (error) {
    URL.revokeObjectURL(url);
    throw error;
  }
  pools.set(key, pool);
  return pool;
}

/** An idle lane, a new one while the pool may grow, else the least busy. */
function laneFor(pool: Pool): Lane {
  let best = pool.lanes[0];
  for (const lane of pool.lanes) {
    if (lane.pending.size === 0) return lane;
    if (lane.pending.size < best.pending.size) best = lane;
  }
  return pool.lanes.length < pool.size ? addLane(pool) : best;
}

/** Live pools: their maximum size and each worker's answered requests. Never
 * secret; for tests and diagnostics. */
export const messageKemPools = (): { size: number; answered: number[] }[] =>
  [...pools.values()].map((pool) => ({
    size: pool.size,
    answered: pool.lanes.map((lane) => lane.answered),
  }));

/** A small pool of workers per actual binary serves all active rooms, so
 * decapsulations for different senders run in parallel. Each caller keeps its
 * own ordering: callers await every operation, and per-sender order comes
 * from their locks, not from the pool. The workers receive the already-loaded
 * WASM from this process, so enabling them contacts no operator. */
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
    const lane = laneFor(pool);
    const id = ++pool.sequence;
    const args = borrowed.map((value) => Uint8Array.from(value));
    const reply = Promise.withResolvers<Uint8Array[]>();
    lane.pending.set(id, reply);
    try {
      lane.worker.postMessage(
        { id, op, args },
        args.map((arg) => arg.buffer),
      );
    } catch (error) {
      lane.pending.delete(id);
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
      if (--pool.references === 0 && !pool.dead) stop(pool);
    },
  };
}
