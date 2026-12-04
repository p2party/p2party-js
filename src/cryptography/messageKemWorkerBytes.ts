import type { LibCrypto } from "./libcrypto";

// Worker instances receive the exact binary already chosen by the local caller.
// This mapping neither fetches a URL nor retains a discarded crypto module.
export const messageKemWorkerBytes = new WeakMap<LibCrypto, ArrayBuffer>();
