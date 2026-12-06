// The ESLint rule that keeps the layers of src/ apart (docs/layers.md).
//
// Every import-like reference in a file under src/ is resolved against the
// file's own path, and the file it reaches is classified by layer:
//
// - a file under src/ must be inside a known layer, and so must every file
//   of src/ it imports;
// - a layer imports only itself and the layers under it;
// - rooms reach the layers under them only through src/rooms/sdk.ts, and
//   that module reaches each of them only through its index path;
// - a layer is imported by a file path, never by its folder: in the package,
//   "../session" would resolve to lib/session.js beside lib/session/;
// - nothing in src/ imports outside src/ except the package.json, so the
//   store server in server/ stays out of every client bundle, and nothing
//   imports the package by its own name, which would reach every layer;
// - any other import names a Node built-in ("node:…") or a package that
//   package.json declares, never a path alias, which would reach a layer
//   unseen;
// - a path separates its parts with "/" only: TypeScript and rollup also
//   take a backslash as a separator, and path.resolve here would not.
//
// Checked: import and export-from declarations, dynamic import() (a template
// literal without expressions, or a const declared with a string, counts as
// its text; any other expression is refused, since it cannot be classified),
// import() types, `import x = require()`, require() calls and triple-slash
// path references.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SRC = path.join(ROOT, "src");
const PACKAGE_JSON = path.join(ROOT, "package.json");
const SELF = /^p2party(?:\/|$)/u;
const manifest = JSON.parse(readFileSync(PACKAGE_JSON, "utf8"));
/** The packages src/ may import by name: the ones package.json declares. */
const DECLARED = new Set(
  [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
  ].flatMap((field) => Object.keys(manifest[field] ?? {})),
);
/** "idb" for "idb", "@scope/name" for "@scope/name/deep". */
const packageName = (specifier) =>
  specifier
    .split("/")
    .slice(0, specifier.startsWith("@") ? 2 : 1)
    .join("/");

/** Each layer of src/ and the layers it may import besides itself. */
export const LAYERS = {
  crypto: [],
  protocol: [],
  session: ["crypto", "protocol"],
  net: ["crypto", "protocol", "session"],
  rendezvous: ["crypto", "protocol", "session", "net"],
  rooms: [],
  entries: ["crypto", "protocol", "session", "net", "rendezvous", "rooms"],
};
/** The one room module that reaches the layers under rooms. */
const ROOMS_SDK = path.join("rooms", "sdk.ts");
const SDK_LAYERS = ["crypto", "protocol", "session", "net"];

// The text of a specifier that can be read without running the code: a
// string, a template literal without expressions, or a const declared with
// one of those.
const staticSpecifier = (node, sourceCode) => {
  if (!node) return undefined;
  if (node.type === "Literal" && typeof node.value === "string")
    return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0)
    return node.quasis[0].value.cooked;
  if (node.type === "Identifier" && sourceCode) {
    for (let scope = sourceCode.getScope(node); scope; scope = scope.upper) {
      const variable = scope.set.get(node.name);
      if (!variable) continue;
      const [definition] = variable.defs;
      return variable.defs.length === 1 &&
        definition.type === "Variable" &&
        definition.parent.kind === "const"
        ? staticSpecifier(definition.node.init)
        : undefined;
    }
  }
  return undefined;
};

const rule = {
  meta: {
    type: "problem",
    docs: {
      description: "Each layer of src/ imports only the layers under it",
    },
    schema: [],
  },
  create(context) {
    const file = path.resolve(context.filename);
    const inSrc = path.relative(SRC, file);
    if (inSrc.startsWith("..") || path.isAbsolute(inSrc)) return {};
    const [home, ...rest] = inSrc.split(path.sep);
    const isSdk = inSrc === ROOMS_SDK;
    const known = rest.length > 0 && Object.hasOwn(LAYERS, home);

    const check = (node, specifier) => {
      if (specifier === undefined) {
        context.report({
          node,
          message:
            "An import in src/ must name a static path (docs/layers.md).",
        });
        return;
      }
      if (SELF.test(specifier)) {
        context.report({
          node,
          message: `src/ never imports the package by its own name (docs/layers.md); '${specifier}' does.`,
        });
        return;
      }
      if (specifier.includes("\\")) {
        context.report({
          node,
          message: `An import path in src/ separates its parts with '/' only (docs/layers.md); '${specifier}' does not.`,
        });
        return;
      }
      if (!specifier.startsWith(".") && !path.isAbsolute(specifier)) {
        if (
          !specifier.startsWith("node:") &&
          !DECLARED.has(packageName(specifier))
        )
          context.report({
            node,
            message: `'${specifier}' is neither a Node built-in ('node:…') nor a package that package.json declares; src/ uses no path aliases (docs/layers.md).`,
          });
        return;
      }
      const target = path.resolve(path.dirname(file), specifier);
      const relative = path.relative(SRC, target);
      if (relative.startsWith("..") || path.isAbsolute(relative)) {
        if (target === PACKAGE_JSON) return;
        context.report({
          node,
          message: `src/ imports nothing outside src/ but package.json, and never the store server in server/ (docs/layers.md); '${specifier}' does.`,
        });
        return;
      }
      const [layer, ...inner] = relative.split(path.sep);
      if (inner.length === 0 && Object.hasOwn(LAYERS, layer)) {
        context.report({
          node,
          message: `Import a layer by a file path, such as '${specifier}/index', not by its folder: in the package the folder name resolves to its bundle (docs/layers.md).`,
        });
        return;
      }
      if (inner.length === 0 || !Object.hasOwn(LAYERS, layer)) {
        context.report({
          node,
          message: `'${specifier}' resolves into src/ outside a known layer (docs/layers.md).`,
        });
        return;
      }
      if (!known || layer === home) return;
      if (home === "rooms") {
        const index = inner.length === 1 && inner[0] === "index";
        if (!isSdk)
          context.report({
            node,
            message: `Rooms import the layers under them only through ./sdk (docs/layers.md); '${specifier}' does not.`,
          });
        else if (!SDK_LAYERS.includes(layer) || !index)
          context.report({
            node,
            message: `src/rooms/sdk.ts imports ${SDK_LAYERS.join(", ")} only through their index paths, such as '../session/index' (docs/layers.md); '${specifier}' is not one.`,
          });
        return;
      }
      if (!LAYERS[home].includes(layer))
        context.report({
          node,
          message: `src/${home} may import only ${[home, ...LAYERS[home]].join(", ")} (docs/layers.md); '${specifier}' reaches src/${layer}.`,
        });
    };

    return {
      Program(node) {
        if (!known)
          context.report({
            node,
            message: `src/${inSrc.split(path.sep).join("/")} is outside the layers of src/: ${Object.keys(LAYERS).join(", ")} (docs/layers.md).`,
          });
        for (const comment of context.sourceCode.getAllComments()) {
          const reference =
            /^\/\s*<reference\s+path\s*=\s*["']([^"']+)["']/u.exec(
              comment.value,
            );
          if (comment.type === "Line" && reference)
            check(comment, reference[1]);
        }
      },
      ImportDeclaration: (node) => check(node, node.source.value),
      ExportNamedDeclaration: (node) =>
        node.source && check(node, node.source.value),
      ExportAllDeclaration: (node) => check(node, node.source.value),
      ImportExpression: (node) =>
        check(node, staticSpecifier(node.source, context.sourceCode)),
      TSImportType: (node) =>
        check(node, node.source?.value ?? node.argument?.literal?.value),
      TSExternalModuleReference: (node) =>
        check(node, staticSpecifier(node.expression)),
      CallExpression(node) {
        if (node.callee.type === "Identifier" && node.callee.name === "require")
          check(node, staticSpecifier(node.arguments[0]));
      },
    };
  },
};

/** The plugin eslint.config.mjs registers as "p2party". */
export default { rules: { layers: rule } };
