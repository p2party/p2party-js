import globals from "globals";
import pluginJs from "@eslint/js";
import tseslint from "typescript-eslint";

// The layers of src/ (docs/layers.md). A module imports its own layer and the
// layers under it, never one above. crypto and protocol are the floor and
// import nothing outside themselves. Rooms reach the layers under them only
// through src/rooms/sdk.ts, which the room build replaces with
// p2party/session; entries may import any layer. Nothing in src/ imports the
// store server in server/.
const LAYERS = [
  "crypto",
  "protocol",
  "session",
  "net",
  "rendezvous",
  "rooms",
  "entries",
];
const BELOW = {
  crypto: [],
  protocol: [],
  session: ["crypto", "protocol"],
  net: ["crypto", "protocol", "session"],
  rendezvous: ["crypto", "protocol", "session", "net"],
  rooms: [],
  "rooms/sdk": ["crypto", "protocol", "session", "net"],
  entries: LAYERS.filter((layer) => layer !== "entries"),
};
const layerRules = (layer) => {
  const home = layer.split("/")[0];
  const banned = [
    ...LAYERS.filter((l) => l !== home && !BELOW[layer].includes(l)),
    "server",
  ];
  const message =
    layer === "rooms"
      ? "Rooms import the layers under them only through ./sdk (docs/layers.md)."
      : `src/${home} may import only ${[home, ...BELOW[layer]].join(", ")} (docs/layers.md).`;
  // A relative specifier that climbs out of the layer into a banned one. The
  // syntax selectors spell "/" as \x2F: esquery regexes cannot contain "/".
  const climb = (slash) =>
    `^(?:\\.\\.${slash})+(?:${banned.join("|")})(?:${slash}|$)`;
  return {
    "no-restricted-imports": [
      "error",
      { patterns: [{ regex: climb("/"), message }] },
    ],
    "no-restricted-syntax": [
      "error",
      ...["ImportExpression", "TSImportType"].map((node) => ({
        selector: `${node}[source.value=/${climb("\\x2F")}/]`,
        message,
      })),
    ],
  };
};
const layerConfigs = Object.keys(BELOW).map((layer) =>
  layer === "rooms/sdk"
    ? { files: ["src/rooms/sdk.ts"], rules: layerRules(layer) }
    : {
        files: [`src/${layer}/**/*.{ts,js,mjs}`],
        ignores: layer === "rooms" ? ["src/rooms/sdk.ts"] : [],
        rules: layerRules(layer),
      },
);

export default [
  {
    ignores: [
      "lib/*",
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
      "rollup.config.ts",
      "rollup.worker.config.ts",
      // Emscripten SDK checkouts. The release workflow caches the SDK into
      // ./emsdk-cache inside the workspace, and emsdk ships its own
      // eslint.config.mjs — `eslint .` then loads that config instead of this
      // one and dies on its unresolvable @eslint/eslintrc import. A bare
      // "emsdk" only matched a file of that exact name, so it never applied.
      "emsdk/**",
      "emsdk-cache/**",
      "src/crypto/libcrypto.js",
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
    files: ["scripts/**/*.{js,mjs}"],
    ...tseslint.configs.disableTypeChecked,
    languageOptions: { globals: globals.node },
    rules: {
      "@typescript-eslint/no-require-imports": "off",
    },
  },
  ...layerConfigs,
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
