import { packageConfig } from "../../scripts/rollupPackage.mjs";

export default packageConfig({ entries: { net: "src/index.ts" } });
