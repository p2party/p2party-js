import globals from "globals";
import pluginJs from "@eslint/js";
import tseslint from "typescript-eslint";

import layers from "./scripts/layerRule.mjs";

export default [
  {
    ignores: [
      "lib/*",
      "packages/*/lib/**",
      "node_modules/*",
      "wasm/*",
      "coverage/*",
      // Preserved browser E2E harnesses (docs/e2e/): run manually per
      // docs/e2e/README.md, not part of the shipped library surface.
      "docs/*",
      // Local session-history scratch space, not project source.
      ".remember/*",
      ".release-stage/**",
      ".superpowers/**",
      // Independent experiments and archived audit fixtures use their own tools.
      "research/**",
      "eslint.config.mjs",
      // Emscripten SDK checkouts. The release workflow caches the SDK into
      // ./emsdk-cache inside the workspace, and emsdk ships its own
      // eslint.config.mjs — `eslint .` then loads that config instead of this
      // one and dies on its unresolvable @eslint/eslintrc import. A bare
      // "emsdk" only matched a file of that exact name, so it never applied.
      "emsdk/**",
      "emsdk-cache/**",
      "packages/crypto/src/libcrypto.js",
      "packages/crypto/libsodium/**",
    ],
  },
  {
    languageOptions: {
      globals: globals.browser,
      parserOptions: { tsconfigRootDir: import.meta.dirname },
    },
  },
  pluginJs.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: [
      "scripts/**/*.{js,mjs,cjs}",
      "packages/*/scripts/**/*.{js,mjs,cjs}",
      "packages/*/rollup.config.mjs",
      // The wallet's tests run in Node (node --test).
      "packages/wallet/tests/**/*.mjs",
    ],
    ...tseslint.configs.disableTypeChecked,
    languageOptions: { globals: globals.node },
    rules: {
      "@typescript-eslint/no-require-imports": "off",
    },
  },
  {
    // The packages of packages/ (docs/layers.md, scripts/layerRule.mjs).
    files: ["packages/*/src/**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}"],
    plugins: { p2party: layers },
    rules: { "p2party/layers": "error" },
  },
  {
    rules: {
      "@typescript-eslint/no-empty-function": "off",
      "@typescript-eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          caughtErrorsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
        },
      ],
    },
  },
];
