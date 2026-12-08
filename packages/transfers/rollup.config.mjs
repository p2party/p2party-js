import { packageConfig } from "../../scripts/rollupPackage.mjs";

export default packageConfig({
  entries: {
    transfers: "src/index.ts",
    wire: "src/wire.ts",
    routing: "src/routing.ts",
  },
});
