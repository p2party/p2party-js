// Scratch (audit only): implementation-independent cost counters for one
// storeReceiveChunk call: IDB cursor advances, indexedDB.open calls and
// transactions, as a function of how many chunks the transfer already holds.
import "node_modules/fake-indexeddb/auto";
const REPO = "";

let advances = 0, opens = 0, txs = 0;
const C = (globalThis as any).IDBCursor.prototype;
const origContinue = C.continue;
C.continue = function (...a: unknown[]) { advances++; return origContinue.apply(this, a); };
const F = (globalThis as any).indexedDB;
const origOpen = F.open.bind(F);
F.open = (...a: unknown[]) => { opens++; return origOpen(...a); };
const D = (globalThis as any).IDBDatabase.prototype;
const origTx = D.transaction;
D.transaction = function (...a: unknown[]) { txs++; return origTx.apply(this, a); };

let nextId = 1;
async function callWorker(method: string, args: unknown[]) {
  await import(`${REPO}/src/db/db.worker.ts`);
  const id = nextId++;
  let captured: any;
  (globalThis as any).postMessage = (m: unknown) => { captured = m; };
  await (globalThis as any).onmessage({ data: structuredClone({ id, method, args }) });
  return captured;
}
const N = 400, LEN = 8;
const chunk = (i: number) => ({
  schemaVersion: 1, roomId: "room-1", fromPeerId: "peer-1", channelLabel: "chat",
  timestamp: 1234, merkleRoot: "ab".repeat(64), hash: "cd".repeat(64), filename: "f.bin",
  messageType: 1, chunkIndex: i, mimeType: "text/plain",
  leafHash: i.toString(16).padStart(128, "0"), realLen: LEN, totalSize: LEN * N,
  data: new Uint8Array(LEN).buffer, storage: "indexeddb",
});
let total = 0;
for (let i = 0; i < N; i++) {
  advances = 0; opens = 0; txs = 0;
  const r = await callWorker("storeReceiveChunk", [chunk(i)]);
  if (r.error) throw new Error(String(r.error?.message ?? r.error));
  total += advances;
  if ([0, 1, 10, 50, 100, 200, 399].includes(i))
    console.log(`chunk #${String(i).padStart(3)} (already held: ${String(i).padStart(3)}): cursor advances=${String(advances).padStart(4)} indexedDB.open=${opens} transactions=${txs}`);
}
console.log(`total cursor advances for ${N} chunks: ${total}  (N^2 = ${N * N})`);
process.exit(0);
