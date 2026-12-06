import { packageConfig } from "../../scripts/rollupPackage.mjs";

export default packageConfig({
  entries: { rooms: "src/index.ts", words: "src/words.ts" },
  preserveModules: true,
});
