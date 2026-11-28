import { test, expect } from "bun:test";
const REPO = "";
const { wrapRatchetSession } = await import(`${REPO}/src/db/ratchetWrap.ts`);

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n)).buffer;

test("wrapRatchetSession cost vs number of classical skipped keys", async () => {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  for (const k of [0, 250, 500, 1000, 2000]) {
    const session = {
      rootSuite: "hybrid-3dh-mlkem768-cpace21-v4",
      roomId: "room",
      peerPublicKey: "ab".repeat(32),
      peerId: "peer",
      rootKey: rnd(32),
      sendingChainKey: rnd(32),
      receivingChainKey: rnd(32),
      dhSelfPub: rnd(32),
      dhSelfSec: rnd(32),
      dhRemotePub: rnd(32),
      Ns: 1, Nr: 1, PN: 0,
      skippedMessageKeys: Array.from({ length: k }, (_, n) => ({ dhPub: rnd(32), n, messageKey: rnd(32) })),
      edgeCryptoState: null,
      updatedAt: Date.now(),
    };
    let t0 = performance.now();
    try {
      await wrapRatchetSession(session as any, key);
    } catch (e) {
      console.log("k=", k, "ERR", (e as Error).message);
      continue;
    }
    const ms = performance.now() - t0;
    console.log(`skipped=${k}  wrapRatchetSession = ${ms.toFixed(1)} ms`);
  }
  expect(true).toBe(true);
}, 120000);
