// The rollup build of one @p2party package, shared by every package's
// rollup.config.mjs. Run from the package's folder (`npm run build -w
// @p2party/<name>`): it reads src/ and writes lib/.
//
// - Each entry becomes lib/<name>.mjs (ES modules only), with declarations
//   beside it; its export's `types` names lib/<entry>.d.mts, an ES module
//   declaration that re-exports lib/<entry>.d.ts. Every other @p2party package, and every Node built-in, stays
//   an import: a package never bundles another, so an application holds one
//   copy of each and one WASM loader.
// - The declarations are emitted against the other packages' built lib/, so
//   a package builds after the packages it uses (the workspace order in the
//   root package.json).
// - A worker is bundled whole (it starts from a blob URL and imports
//   nothing), before the entries that inline its text; `npm run dist`
//   minifies it.
// - The entries are not minified: the application's bundler minifies them
//   with its own code, and the Node-only branch of the WASM loader keeps the
//   indirect `import()` that stops a browser bundler from resolving it.
// - `assets`, and the hand-written declarations of src/, are copied from
//   src/ to lib/ beside the bundle.
// - P2PARTY_OUTPUT_DIR writes elsewhere than lib/: the release builds into a
//   fresh staging tree. The output folder is emptied first.
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import commonjs from "@rollup/plugin-commonjs";
import json from "@rollup/plugin-json";
import resolve from "@rollup/plugin-node-resolve";
import replace from "@rollup/plugin-replace";
import terser from "@rollup/plugin-terser";
import typescript from "@rollup/plugin-typescript";

const isDist = process.env.NODE_ENV === "production";
const dir = process.env.P2PARTY_OUTPUT_DIR ?? "lib";
// The output is built from nothing, so a file whose source is gone does not
// linger in lib/ and ship.
rmSync(dir, { recursive: true, force: true });

/** Another package, a Node built-in or the CommonJS `module` the WASM glue
 * names: imported, never bundled. */
const external = (id) =>
  id.startsWith("@p2party/") || id.startsWith("node:") || id === "module";

const typescriptPlugin = () =>
  typescript({
    tsconfig: "tsconfig.build.json",
    sourceMap: !isDist,
    inlineSources: false,
    declaration: true,
    declarationMap: !isDist,
    outDir: dir,
  });

const minify = () => isDist && terser({ ecma: 2025, toplevel: true });

/** The text of a worker built into lib/, read when the entry is bundled. */
const builtText = (file) => () =>
  JSON.stringify(readFileSync(path.join(dir, file), "utf8"));

/** The hand-written declarations of src/ (TypeScript emits none for them). */
const declarationInputs = () =>
  readdirSync("src", { recursive: true }).filter((file) =>
    file.endsWith(".d.ts"),
  );

const copyAssets = (assets) => ({
  name: "p2party-assets",
  writeBundle() {
    for (const file of [...assets, ...declarationInputs()]) {
      mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
      copyFileSync(path.join("src", file), path.join(dir, file));
    }
  },
});

/**
 * The declarations an export's `types` names: lib/<entry>.d.mts, which
 * re-exports lib/<entry>.d.ts. The package has no "type": "module", so
 * TypeScript under NodeNext reads its .d.ts files as CommonJS and accepts a
 * default import that fails in Node; an .mts declaration is an ES module
 * whatever the package says, so the default import is refused. The .d.ts
 * files stay as they are: their extensionless imports resolve as CommonJS
 * ones do.
 */
const moduleDeclaration = (entry) => `export * from "./${entry}.js";\n`;

const moduleDeclarations = (inputs) => ({
  name: "p2party-module-declarations",
  writeBundle() {
    for (const input of inputs) {
      const entry = path
        .relative("src", input)
        .replace(/\.ts$/u, "")
        .split(path.sep)
        .join("/");
      if (!existsSync(path.join(dir, `${entry}.d.ts`)))
        throw new Error(`${input} emitted no lib/${entry}.d.ts`);
      writeFileSync(
        path.join(dir, `${entry}.d.mts`),
        moduleDeclaration(path.basename(entry)),
      );
    }
  },
});

/**
 * @param {object} options
 * @param {Record<string, string>} options.entries lib/<name>.mjs from src/…
 * @param {{ input: string, file: string, format: "es" | "iife" }[]} [options.workers]
 * @param {Record<string, string>} [options.inline] process.env.<NAME> to the
 *   lib/ file whose text replaces it
 * @param {string[]} [options.assets] files of src/ copied to lib/
 * @param {boolean} [options.preserveModules] one output file per module
 */
export const packageConfig = ({
  entries,
  workers = [],
  inline = {},
  assets = [],
  preserveModules = false,
}) => {
  const workerConfigs = workers.map(({ input, file, format }) => ({
    input,
    output: {
      file: path.join(dir, file),
      format,
      sourcemap: !isDist,
    },
    plugins: [
      resolve({ browser: true }),
      commonjs(),
      typescriptPlugin(),
      minify(),
    ],
    external: (id) => {
      if (id.startsWith("@p2party/"))
        throw new Error(`${file} is bundled whole; it cannot import ${id}`);
      return false;
    },
  }));

  const values = {
    ...Object.fromEntries(
      Object.entries(inline).map(([name, file]) => [
        `process.env.${name}`,
        builtText(file),
      ]),
    ),
    "process.env.NODE_ENV": JSON.stringify(
      isDist ? "production" : "development",
    ),
    preventAssignment: true,
  };

  const sources = Object.fromEntries(
    Object.entries(entries).map(([name, input]) => [path.resolve(input), name]),
  );
  const entryConfig = {
    input: entries,
    external,
    plugins: [
      replace(values),
      resolve({ browser: true, preferBuiltins: false }),
      commonjs(),
      json({ compact: true, preferConst: true }),
      typescriptPlugin(),
      copyAssets(assets),
      moduleDeclarations(Object.values(entries)),
    ],
    output: {
      dir,
      format: "es",
      sourcemap: !isDist,
      // `with { type: "json" }`, as written: Node 26 refuses the older
      // `assert` form rollup writes by default.
      importAttributesKey: "with",
      ...(preserveModules
        ? {
            // One output file per source module, so an application's bundler
            // splits the package the way it splits its own code.
            preserveModules: true,
            preserveModulesRoot: "src",
            entryFileNames: (chunk) =>
              `${sources[chunk.facadeModuleId] ?? "[name]"}.mjs`,
          }
        : {
            entryFileNames: "[name].mjs",
            chunkFileNames: "[name]-[hash].mjs",
          }),
    },
  };
  return [...workerConfigs, entryConfig];
};
