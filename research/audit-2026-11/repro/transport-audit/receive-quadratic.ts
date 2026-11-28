// Scratch benchmark (audit only): per-chunk cost of the worker's
// storeReceiveChunk as a transfer grows. Drives the real onmessage handler
// exactly like tests/db/db.worker.test.ts does.
import "node_modules/fake-indexeddb/auto";

const REPO = "";
let nextId = 1;
async function callWorker(method: string, args: unknown[]) {
  await import(`${REPO}/src/db/db.worker.ts`);
  const id = nextId++;
  let captured: any;
  (globalThis as any).postMessage = (message: unknown) => {
    captured = message;
  };
  const handler = (globalThis as any).onmessage;
  await handler({ data: structuredClone({ id, method, args }) });
  if (!captured || captured.id !== id) throw new Error("no response");
  return captured;
}

const N = Number(process.argv[2] ?? 2000);
const BATCH = Number(process.argv[3] ?? 250);
const LEN = 8;
const chunk = (i: number) => ({
  schemaVersion: 1,
  roomId: "room-1",
  fromPeerId: "peer-1",
  channelLabel: "chat",
  timestamp: 1234,
  merkleRoot: "ab".repeat(64),
  hash: "cd".repeat(64),
  filename: "f.bin",
  messageType: 1,
  chunkIndex: i,
  mimeType: "text/plain",
  leafHash: i.toString(16).padStart(128, "0"),
  realLen: LEN,
  totalSize: LEN * N,
  data: new Uint8Array(LEN).buffer,
  storage: "indexeddb",
});

let t = performance.now();
const start = t;
for (let i = 0; i < N; i++) {
  const r = await callWorker("storeReceiveChunk", [chunk(i)]);
  if (r.error) throw new Error(String(r.error?.message ?? r.error));
  if ((i + 1) % BATCH === 0) {
    const now = performance.now();
    console.log(
      `chunks ${String(i + 1 - BATCH).padStart(5)}..${String(i + 1).padStart(5)}: ${((now - t) / BATCH).toFixed(2)} ms/chunk  (stored=${r.result.stored} savedSize=${r.result.savedSize} complete=${r.result.complete})`,
    );
    t = now;
  }
}
console.log(`total ${(performance.now() - start).toFixed(0)} ms for ${N} chunks`);
process.exit(0);
