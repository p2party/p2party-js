import type { LibCrypto } from "./libcrypto";
import cryptoMemory from "./memory";
import { wasmLoader } from "./wasmLoader";
import {
  MAX_CONCURRENT_SEND_CRYPTO,
  MAX_QUEUED_SEND_CRYPTO,
} from "../utils/constants";

export interface SendCryptoLease {
  encryption: LibCrypto;
  merkle: LibCrypto;
  release(): void;
}

type Slot = [WebAssembly.Memory, WebAssembly.Memory];
type Waiter = { grant(slot: Slot): void };

// Slots contain only zeroed backing stores between sends. A new WASM
// instance restores its own data segments, stack globals and allocator before
// using a slot. In particular a trapped allocator is never run again.
export class SendCryptoPool {
  private readonly idle: Slot[] = [];
  private readonly waiting = new Map<string, Waiter[]>();
  private slots = 0;
  private queued = 0;

  constructor(
    private readonly capacity = MAX_CONCURRENT_SEND_CRYPTO,
    private readonly memory = cryptoMemory.protocolV3Memory,
    private readonly instantiate = wasmLoader,
  ) {}

  private take(room: string, signal: AbortSignal): Promise<Slot> {
    signal.throwIfAborted();
    const slot = this.idle.pop();
    if (slot) return Promise.resolve(slot);
    if (this.slots < this.capacity) {
      const pair: Slot = [this.memory(), this.memory()];
      this.slots++;
      return Promise.resolve(pair);
    }
    if (this.queued >= MAX_QUEUED_SEND_CRYPTO)
      throw new Error("Too many transfers waiting for cryptography");
    return new Promise((resolve, reject) => {
      const queue = this.waiting.get(room) ?? [];
      const abort = () => {
        queue.splice(queue.indexOf(waiter), 1);
        this.queued--;
        if (!queue.length) this.waiting.delete(room);
        reject(signal.reason);
      };
      const waiter = {
        grant: (pair: Slot) => {
          signal.removeEventListener("abort", abort);
          resolve(pair);
        },
      };
      queue.push(waiter);
      this.waiting.set(room, queue);
      this.queued++;
      signal.addEventListener("abort", abort, { once: true });
    });
  }

  private put(pair: Slot) {
    for (const memory of pair) {
      new Uint8Array(memory.buffer).fill(0);
      // Detach any typed-array view retained by a completed send. The memory
      // is fixed-size; grow(0) replaces its ArrayBuffer without adding pages.
      memory.grow(0);
    }
    const next = this.waiting.entries().next();
    if (next.done) {
      this.idle.push(pair);
      return;
    }
    const [room, queue] = next.value;
    const waiter = queue.shift()!;
    this.waiting.delete(room);
    if (queue.length) this.waiting.set(room, queue);
    this.queued--;
    waiter.grant(pair);
  }

  async acquire(room: string, signal: AbortSignal): Promise<SendCryptoLease> {
    const pair = await this.take(room, signal);
    try {
      signal.throwIfAborted();
      const encryption = await this.instantiate(pair[0]);
      const merkle = await this.instantiate(pair[1]);
      signal.throwIfAborted();
      return this.lease(pair, encryption, merkle);
    } catch (error) {
      this.put(pair);
      throw error;
    }
  }

  private lease(
    pair: Slot,
    encryption: LibCrypto,
    merkle: LibCrypto,
  ): SendCryptoLease {
    const first = Proxy.revocable(encryption, {});
    const second = Proxy.revocable(merkle, {});
    // A retained delivery error or callback can hold this lease. Clearing the
    // function also drops its references to the reusable backing stores.
    let release: (() => void) | undefined = () => {
      first.revoke();
      second.revoke();
      this.put(pair);
    };
    return {
      encryption: first.proxy,
      merkle: second.proxy,
      release() {
        const finish = release;
        release = undefined;
        finish?.();
      },
    };
  }
}

export const sendCryptoPool = new SendCryptoPool();
