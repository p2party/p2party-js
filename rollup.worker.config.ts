import path from "path";
import typescript from "@rollup/plugin-typescript";
import { nodeResolve } from "@rollup/plugin-node-resolve";
import commonjs from "@rollup/plugin-commonjs";
import terser from "@rollup/plugin-terser";

const isDist = process.env.NODE_ENV === "production";
const dir = process.env.P2PARTY_OUTPUT_DIR ?? "lib";

const workerConfig = (input, output) => ({
  input,
  output: {
    file: path.join(dir, output),
    format: output === "db.worker.js" ? "es" : "iife",
    sourcemap: !isDist,
  },
  plugins: [
    nodeResolve({
      browser: true, // Ensures browser-compatible imports
    }),

    output !== "db.worker.js" && commonjs(),
    typescript({
      sourceMap: !isDist,
      inlineSources: false,
      declaration: true,
      declarationMap: !isDist,
      outDir: `${dir}`,
    }),

    isDist &&
      terser({
        ecma: 2025,
        toplevel: true,
      }),
  ],
  external: [],
});
export default [
  workerConfig("src/db/db.worker.ts", "db.worker.js"),
  workerConfig(
    "src/cryptography/messageKem.worker.ts",
    "message-kem.worker.js",
  ),
];
