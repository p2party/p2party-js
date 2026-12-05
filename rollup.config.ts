import path from "path";
import fs from "fs";
import terser from "@rollup/plugin-terser";
import commonjs from "@rollup/plugin-commonjs";
import json from "@rollup/plugin-json";
import resolve from "@rollup/plugin-node-resolve";
import typescript from "@rollup/plugin-typescript";
import replace from "@rollup/plugin-replace";
import analyzer from "rollup-plugin-analyzer";

const dir = process.env.P2PARTY_OUTPUT_DIR ?? "lib";
const rootInput = "src/index.ts";
const sessionInput = "src/session.ts";
const packageJson = JSON.parse(fs.readFileSync("package.json", "utf-8"));

const isDist = process.env.NODE_ENV === "production";
const isSessionOnly = process.env.P2PARTY_ROLLUP_TARGET === "session";
const isRoomOnly = process.env.P2PARTY_ROLLUP_TARGET === "room";
const shouldAnalyze = process.env.P2PARTY_ANALYZE !== "false";

const createPlugins = (includeIndexedDbWorker) => {
  const values = {
    "process.env.P2PARTY_KEM_WORKER_JS": JSON.stringify(
      fs.readFileSync(path.resolve(dir, "message-kem.worker.js"), "utf8"),
    ),
    ...(includeIndexedDbWorker
      ? {
          "process.env.INDEXEDDB_WORKER_JS": JSON.stringify(
            fs.readFileSync(path.resolve(dir, "db.worker.js"), {
              encoding: "utf-8",
            }),
          ),
        }
      : {}),
    "process.env.P2PARTY_VERSION": JSON.stringify(packageJson.version),
    // The browser root has no filesystem, so its WASM always comes from the
    // network under SRI. Folding this to "false" lets terser drop the Node
    // local-read branch entirely, which keeps `import("node:fs/promises")` out
    // of the browser bundle — terser constant-folds indirect specifiers back
    // into literals, and a downstream Vite/webpack build would then try to
    // resolve a node: builtin it can never satisfy.
    "process.env.P2PARTY_LOCAL_WASM": JSON.stringify(
      includeIndexedDbWorker ? "false" : "true",
    ),
    "process.env.NODE_ENV": isDist
      ? JSON.stringify("production")
      : JSON.stringify("development"),
    preventAssignment: true,
  };

  return [
    replace(values),

    resolve({
      browser: true,
      preferBuiltins: false,
    }),

    commonjs(),

    json({
      compact: true,
      preferConst: true,
    }),

    typescript({
      sourceMap: !isDist,
      inlineSources: false,
      declaration: true,
      declarationMap: !isDist,
      exclude: ["playwright*", "rollup*"],
      outDir: `${dir}`,
    }),

    isDist &&
      terser({
        ecma: 2025,
        toplevel: true,
      }),

    shouldAnalyze && analyzer(),
  ];
};

const sessionConfig = {
  input: sessionInput,
  plugins: createPlugins(false),
  external: ["module"],
  output: [
    {
      file: path.join(dir, "session.mjs"),
      format: "es",
      esModule: true,
      interop: "esModule",
      exports: "named",
      sourcemap: !isDist,
    },
    {
      file: path.join(dir, "session.js"),
      format: "cjs",
      esModule: false,
      interop: "auto",
      exports: "named",
      sourcemap: !isDist,
    },
  ],
};

const verifierConfig = {
  input: "src/contactVerifier.ts",
  plugins: createPlugins(false),
  output: { file: path.join(dir, "contact-verifier.mjs"), format: "es" },
};

const wordSuggestionsConfig = {
  input: "src/roomWords.ts",
  plugins: createPlugins(false),
  output: { file: path.join(dir, "room-words.mjs"), format: "es" },
};

// p2party/room-testing: the test stand-in for group envelopes, one file.
const roomTestingConfig = {
  input: "src/roomTesting.ts",
  plugins: createPlugins(false),
  output: { file: path.join(dir, "room-testing.mjs"), format: "es" },
};

// p2party/room is browser ESM, one output file per source module, so an
// application's bundler can split it the way it splits its own code: a page
// that only parses an invitation link does not load the room transport.
// It imports the store-free session through its public entry point, so a page
// holds one copy of it and one WASM loader.
const roomExternals = new Map([
  [path.resolve("src/session"), "p2party/session"],
]);
const roomEntryPoints = {
  name: "room-entry-points",
  resolveId(source, importer) {
    if (!source.startsWith(".") || !importer) return null;
    const target = path.resolve(path.dirname(importer), source);
    const id = roomExternals.get(target.replace(/\.ts$/u, ""));
    return id ? { id, external: true } : null;
  },
};
const roomConfig = {
  input: "src/room.ts",
  plugins: [roomEntryPoints, ...createPlugins(false)],
  output: {
    dir,
    format: "es",
    preserveModules: true,
    preserveModulesRoot: "src",
    entryFileNames: "[name].mjs",
    sourcemap: !isDist,
  },
};

const rootPlugins = isSessionOnly || isRoomOnly ? [] : createPlugins(true);
const rootConfigs = [
  // UMD
  {
    input: rootInput,
    plugins: [
      ...rootPlugins,
      replace({
        "process.env.NODE_ENV": JSON.stringify("production"),
        preventAssignment: true,
      }),
      terser({
        ecma: 2025,
        toplevel: true,
      }),
    ],
    output: {
      name: "p2party",
      file: path.join(dir, "index.min.js"),
      format: "umd",
      esModule: false,
      interop: "default",
      extend: true,
      sourcemap: !isDist,
      exports: "named",
    },
  },

  // ESM and CJS
  {
    input: rootInput,
    plugins: rootPlugins,
    external: ["module", "@reduxjs/toolkit"],
    output: [
      {
        file: path.join(dir, "index.mjs"),
        esModule: true,
        interop: "esModule",
        exports: "named",
        sourcemap: !isDist,
      },
      {
        file: path.join(dir, "index.js"),
        format: "cjs",
        esModule: false,
        interop: "auto",
        exports: "named",
        sourcemap: !isDist,
      },
    ],
  },
];

export default isRoomOnly
  ? [roomConfig]
  : isSessionOnly
    ? [
        sessionConfig,
        verifierConfig,
        wordSuggestionsConfig,
        roomConfig,
        roomTestingConfig,
      ]
    : [
        ...rootConfigs,
        sessionConfig,
        verifierConfig,
        wordSuggestionsConfig,
        roomConfig,
        roomTestingConfig,
      ];
