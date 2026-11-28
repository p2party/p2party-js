// Read-only check: does ondemos.verifyProof reject a proof whose trailing
// Ed25519 signature has been destroyed? Uses the already-built core-js bundle.
const mod = require("<ondemos>/core-js/lib/index.js");
const ondemos = mod.default ?? mod;
(async () => {
  const n = 4;
  const ids = await ondemos.generateIdentities(n);
  const details = await ondemos.generateCommitDetails(ids.nonces, ids.publicKeys);
  const initialCommit = new Uint8Array(64); // arbitrary previous commit
  const commit = await ondemos.commit(details, initialCommit);
  const proof = await ondemos.generateProof(0, commit, initialCommit, ids.nonces, ids.publicKeys, ids.secretKeys);
  const ok = await ondemos.verifyProof(commit, proof);
  console.log("honest proof ->", ok, "proof bytes:", proof.length);
  const forged = proof.slice();
  forged.fill(0, forged.length - 64); // zero the 64-byte signature
  try {
    const r = await ondemos.verifyProof(commit, forged);
    console.log("signature zeroed ->", r, "(ACCEPTED: signature is not checked)");
  } catch (e) {
    console.log("signature zeroed -> REJECTED:", e.message);
  }
  const forged2 = proof.slice();
  for (let i = forged2.length - 64; i < forged2.length; i++) forged2[i] ^= 0xff;
  try {
    const r = await ondemos.verifyProof(commit, forged2);
    console.log("signature bit-flipped ->", r, "(ACCEPTED)");
  } catch (e) {
    console.log("signature bit-flipped -> REJECTED:", e.message);
  }
})().catch((e) => { console.error("harness error:", e); process.exit(1); });
