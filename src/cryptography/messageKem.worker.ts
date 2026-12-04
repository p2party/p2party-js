import libcrypto from "./libcrypto";
import { createHqc5Backend } from "./mlkem";
import { secureRandomUint32 } from "./random";

type Request = {
  id: number;
  op: "generate" | "encapsulate" | "decapsulate";
  args: Uint8Array[];
};
let backend: Promise<ReturnType<typeof createHqc5Backend>> | undefined;
const worker = globalThis as unknown as {
  onmessage:
    ((event: MessageEvent<{ wasm: ArrayBuffer } | Request>) => void) | null;
  postMessage(message: unknown, transfer: Transferable[]): void;
};
worker.onmessage = ({ data }) => {
  if ("wasm" in data) {
    backend ??= libcrypto({
      wasmBinary: data.wasm,
      wasmMemory: new WebAssembly.Memory({ initial: 32, maximum: 32 }),
      getRandomValue: secureRandomUint32,
    }).then(createHqc5Backend);
    return;
  }
  void perform(data);
};
async function perform({ id, op, args }: Request) {
  try {
    const kem = await backend;
    if (!kem) throw Error("Message KEM worker is uninitialized");
    let values: Uint8Array[], cleanup: () => void;
    switch (op) {
      case "generate": {
        const pair = await kem.generateKeyPair();
        values = [pair.publicKey, pair.secretKey];
        cleanup = pair.destroy;
        break;
      }
      case "encapsulate": {
        const result = await kem.encapsulate(args[0]);
        values = [result.ciphertext, result.sharedSecret];
        cleanup = result.destroy;
        break;
      }
      case "decapsulate": {
        const result = await kem.decapsulate(args[0], args[1]);
        values = [result.sharedSecret];
        cleanup = result.destroy;
        break;
      }
      default:
        throw Error("Invalid message KEM operation");
    }
    // Send ownership of fresh output buffers. Our original secret copies are
    // wiped even when posting the response fails.
    try {
      const owned = values.map((value) => Uint8Array.from(value));
      worker.postMessage(
        { id, values: owned },
        owned.map((value) => value.buffer),
      );
    } finally {
      cleanup();
    }
  } catch {
    worker.postMessage({ id, failed: true }, []);
  } finally {
    for (const arg of args) arg.fill(0);
  }
}
