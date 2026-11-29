import {
  wasmLoader as loadBefore,
  setWasmSourceUrl as pinBefore,
} from "previous-wasm-loader";
import { setWasmSourceUrl as pinAfter } from "../../../src/cryptography/wasmLoader";
import memory from "../../../src/cryptography/memory";
import { SendCryptoPool } from "../../../src/cryptography/sendCryptoPool";

window.compareSetup = async () => {
  const url = new URL("/crypto.wasm", location.origin);
  pinBefore(url);
  pinAfter(url);
  const pool = new SendCryptoPool();
  const signal = new AbortController().signal;
  const measure = async (pooled) => {
    const start = performance.now();
    if (pooled) {
      const lease = await pool.acquire("benchmark", signal);
      const elapsed = performance.now() - start;
      lease.release();
      return elapsed;
    }
    await loadBefore(memory.protocolV3Memory());
    await loadBefore(memory.protocolV3Memory());
    return performance.now() - start;
  };
  await measure(false);
  await measure(true);
  const before = [],
    after = [];
  for (let i = 0; i < 30; i++) {
    for (const pooled of i % 2 ? [true, false] : [false, true]) {
      (pooled ? after : before).push(await measure(pooled));
    }
  }
  return { before, after };
};
