// Scratch (audit only): cost of ONE getMerkleProof call as the leaf count
// grows. The send path calls it once per chunk on the first pass
// (src/handlers/handleSendMessage.ts:255-264, :1266-1275).
const REPO = "";
const { getMerkleProof, getMerkleRoot } = await import(`${REPO}/src/cryptography/merkle.ts`);
const cryptoMemory = (await import(`${REPO}/src/cryptography/memory.ts`)).default;
const { wasmLoader } = await import(`${REPO}/src/cryptography/wasmLoader.ts`);

for (const n of [1000, 4000, 16000, 19270]) {
  const leaves = crypto.getRandomValues(new Uint8Array(64 * Math.min(n, 1000)));
  const all = new Uint8Array(64 * n);
  for (let i = 0; i < n; i += 1000) all.set(leaves.subarray(0, Math.min(1000, n - i) * 64), i * 64);
  // make leaves distinct so lookup is unambiguous
  const dv = new DataView(all.buffer);
  for (let i = 0; i < n; i++) dv.setUint32(i * 64, i);
  const module = await wasmLoader(cryptoMemory.getMerkleProofMemory(n));
  const reps = 20;
  const t0 = performance.now();
  for (let r = 0; r < reps; r++) {
    const idx = Math.floor(((r + 0.5) / reps) * n);
    await getMerkleProof(all, all.subarray(idx * 64, idx * 64 + 64), module, 4 + 48 * 65);
  }
  const per = (performance.now() - t0) / reps;
  console.log(`leaves=${String(n).padStart(6)}  ${per.toFixed(2)} ms/proof  -> whole first pass ~ ${((per * n) / 1000).toFixed(1)} s of proof CPU`);
}
process.exit(0);
