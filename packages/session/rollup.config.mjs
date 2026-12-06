import { packageConfig } from "../../scripts/rollupPackage.mjs";

export default packageConfig({
  entries: {
    session: "src/index.ts",
    identity: "src/identity.ts",
    "contact-verifier": "src/contactVerifier.ts",
    internal: "src/internal.ts",
  },
  workers: [
    { input: "src/db/db.worker.ts", file: "db.worker.js", format: "es" },
  ],
  inline: { INDEXEDDB_WORKER_JS: "db.worker.js" },
});
