import { packageConfig } from "../../scripts/rollupPackage.mjs";

export default packageConfig({
  entries: { crypto: "src/index.ts" },
  workers: [
    {
      input: "src/messageKem.worker.ts",
      file: "message-kem.worker.js",
      format: "iife",
    },
  ],
  inline: { P2PARTY_KEM_WORKER_JS: "message-kem.worker.js" },
  assets: ["libcrypto.wasm", "libcrypto.provenance.json", "wordlist.json"],
});
