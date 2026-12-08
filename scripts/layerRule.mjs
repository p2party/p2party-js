// The ESLint rule that keeps the packages of packages/ apart (docs/layers.md).
//
// Every import-like reference in a file under packages/<name>/src/ is read,
// and the module it reaches is classified:
//
// - a package is one of the known packages, and imports only the packages
//   under it, each by its name ("@p2party/session"), never by a path into
//   its folder;
// - a package imports another only through an entry that package exports
//   ("@p2party/session/identity", not "@p2party/session/src/db/api"), and
//   only one that its own package.json lists as a dependency, so a bundle
//   holds one copy of each package and one WASM loader; an entry that
//   package marks internal ("p2party"."internal") only if it names the
//   importing package;
// - a package never imports itself by name, and its relative imports stay
//   inside its own src/, except its own package.json; so the store server
//   in server/ and the tests stay out of every bundle;
// - any other import names a Node built-in ("node:…") or a package that the
//   package's package.json declares as a dependency or peer dependency,
//   never a devDependency nor a path alias, which would reach a package
//   unseen; an @p2party package released from another repository (the
//   wallet's @p2party/ledger-client) is such a package;
// - a library the package's build inlines into a worker ("p2party"."inlines":
//   the worker's input and the reason) is imported only by the files of that
//   worker's bundle: those its input reaches through relative imports, and
//   no entry of the package reaches, so no entry bundles it;
// - a relative import names a file, never a folder;
// - a path separates its parts with "/" only: TypeScript and rollup also
//   take a backslash as a separator, and path.resolve here would not;
// - a relative path is placed where it really leads, through every symlink
//   on the way, as rollup and TypeScript resolve it: a link from one
//   package's src/ into another's would otherwise inline a second copy
//   (tests/layers.test.ts also refuses any symlink under packages/*/src/).
//
// Checked: import and export-from declarations, dynamic import() (a template
// literal without expressions, or a const declared with a string, counts as
// its text; any other expression is refused, since it cannot be classified),
// import() types, `import x = require()`, require() calls and triple-slash
// path references.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";

import ts from "typescript";

/**
 * Where `target` really is: the real path of the target when it exists,
 * otherwise of its nearest existing folder with the rest appended (an
 * import names a file without its extension).
 */
const realTarget = (target) => {
  const rest = [];
  let existing = target;
  while (!existsSync(existing)) {
    const parent = path.dirname(existing);
    if (parent === existing) return target;
    rest.unshift(path.basename(existing));
    existing = parent;
  }
  return path.join(realpathSync(existing), ...rest);
};

const ROOT = realTarget(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."),
);
const PACKAGES = path.join(ROOT, "packages");
const SCOPE = "@p2party/";

/** Each package and the packages it may import besides itself. */
export const LAYERS = {
  crypto: [],
  protocol: [],
  session: ["crypto", "protocol"],
  net: ["crypto", "protocol", "session"],
  rendezvous: ["crypto", "protocol", "session", "net"],
  rooms: ["crypto", "protocol", "session", "net"],
  transfers: ["crypto", "protocol", "net", "rooms"],
  wallet: [],
};

const manifests = new Map();
/** packages/<name>/package.json, read once. */
const manifest = (name) => {
  if (!manifests.has(name)) {
    const file = path.join(PACKAGES, name, "package.json");
    manifests.set(
      name,
      existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {},
    );
  }
  return manifests.get(name);
};
/**
 * The packages a package's sources may import by name: its dependencies and
 * peer dependencies, which an application installs beside it. A
 * devDependency builds or tests the package; imported by src/, the build
 * would inline it unannounced.
 */
const declared = (name) =>
  new Set(
    [manifest(name).dependencies, manifest(name).peerDependencies].flatMap(
      (field) => Object.keys(field ?? {}),
    ),
  );

const SOURCE_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
];
/** The source file a relative import names, as rollup and TypeScript find it:
 * as written, or without its extension. */
const sourceFile = (target) =>
  [target, ...SOURCE_EXTENSIONS.map((extension) => target + extension)]
    .filter(
      (file) =>
        SOURCE_EXTENSIONS.includes(path.extname(file)) &&
        existsSync(file) &&
        statSync(file).isFile(),
    )
    .map(realTarget)[0];
/** Every source file that `inputs` reach through relative imports, type
 * imports included, as they are on disk. */
const reached = (inputs) => {
  const seen = new Set();
  const queue = [...inputs];
  while (queue.length > 0) {
    const file = queue.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const { importedFiles } = ts.preProcessFile(
      readFileSync(file, "utf8"),
      true,
      true,
    );
    for (const { fileName } of importedFiles) {
      if (!fileName.startsWith(".")) continue;
      const next = sourceFile(path.resolve(path.dirname(file), fileName));
      if (next) queue.push(next);
    }
  }
  return seen;
};
/**
 * Where a package's build inlines `library` ("p2party"."inlines"): the worker
 * input it names, and the files of that worker's bundle, which its input
 * reaches and none of the package's entries (their "p2party-source") reaches.
 * Undefined when the package does not inline it. Read from disk at each
 * import of such a library, so the answer follows the files as they change.
 */
const inlined = (name, library) => {
  const declaration = manifest(name).p2party?.inlines?.[library];
  if (declaration === undefined) return undefined;
  const root = path.join(PACKAGES, name);
  const { into } = declaration;
  const input = typeof into === "string" && sourceFile(path.join(root, into));
  if (!input) return { into, files: new Set() };
  const entries = reached(
    Object.values(manifest(name).exports ?? {})
      .map((target) => target?.["p2party-source"])
      .filter((source) => typeof source === "string")
      .map((source) => sourceFile(path.join(root, source)))
      .filter(Boolean),
  );
  return {
    into,
    files: new Set([...reached([input])].filter((file) => !entries.has(file))),
  };
};
/** The entries a package exports: ".", "./identity", "./libcrypto.wasm"… */
const entries = (name) => {
  const { exports } = manifest(name);
  if (exports === undefined) return new Set(["."]);
  if (typeof exports === "string" || !Object.keys(exports)[0]?.startsWith("."))
    return new Set(["."]);
  return new Set(Object.keys(exports));
};
/** "idb" for "idb", "@scope/name" for "@scope/name/deep". */
const packageName = (specifier) =>
  specifier
    .split("/")
    .slice(0, specifier.startsWith("@") ? 2 : 1)
    .join("/");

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
      description:
        "Each package of packages/ imports only the packages under it, by name",
    },
    schema: [],
  },
  create(context) {
    const file = realTarget(path.resolve(context.filename));
    const inPackages = path.relative(PACKAGES, file);
    if (inPackages.startsWith("..") || path.isAbsolute(inPackages)) return {};
    const [home, folder] = inPackages.split(path.sep);
    if (folder !== "src") return {};
    const known = Object.hasOwn(LAYERS, home);
    const src = path.join(PACKAGES, home, "src");
    const ownManifest = path.join(PACKAGES, home, "package.json");

    const check = (node, specifier) => {
      const report = (message) =>
        context.report({ node, message: `${message} (docs/layers.md).` });
      if (specifier === undefined)
        return report(`An import in @p2party/${home} must name a static path`);
      if (specifier.includes("\\"))
        return report(
          `An import path separates its parts with '/' only; '${specifier}' does not`,
        );
      if (!specifier.startsWith(".") && !path.isAbsolute(specifier)) {
        if (specifier.startsWith("node:")) return;
        const name = packageName(specifier);
        if (name.startsWith(SCOPE)) {
          const target = name.slice(SCOPE.length);
          const entry = `.${specifier.slice(name.length)}`;
          if (target === home)
            return report(
              `@p2party/${home} never imports itself by name; '${specifier}' does`,
            );
          if (!Object.hasOwn(LAYERS, target)) {
            if (!declared(home).has(name))
              return report(
                `'${specifier}' is neither a package of packages/ nor one that @p2party/${home}'s package.json declares`,
              );
            return;
          }
          if (!LAYERS[home].includes(target))
            return report(
              `@p2party/${home} may import only ${LAYERS[home].map((layer) => `@p2party/${layer}`).join(", ") || "no other @p2party package"}; '${specifier}' is not one`,
            );
          if (!declared(home).has(name))
            return report(
              `@p2party/${home} imports '${name}', which its package.json does not list in dependencies`,
            );
          if (!entries(target).has(entry))
            return report(
              `'${specifier}' is not an entry that ${name} exports: ${[...entries(target)].join(", ")}`,
            );
          const internal = manifest(target).p2party?.internal?.[entry];
          if (internal && !internal.for?.includes(`${SCOPE}${home}`))
            return report(
              `'${specifier}' is internal to ${name}, for ${internal.for?.join(", ") || "no other package"} only`,
            );
          return;
        }
        if (declared(home).has(name)) return;
        const inline = inlined(home, name);
        if (inline === undefined)
          return report(
            `'${specifier}' is neither a Node built-in ('node:…') nor a package that @p2party/${home}'s package.json declares; no path aliases`,
          );
        if (typeof inline.into !== "string" || inline.files.size === 0)
          return report(
            `@p2party/${home}'s package.json inlines '${name}' into ${typeof inline.into === "string" ? `'${inline.into}', which is not a worker input that no entry reaches` : 'no worker: name the worker input, "into"'}`,
          );
        if (!inline.files.has(file))
          return report(
            `'${specifier}' is inlined into the worker '${inline.into}' alone: only the files that worker reaches, and no entry of @p2party/${home} reaches, import it`,
          );
        return;
      }
      const target = realTarget(path.resolve(path.dirname(file), specifier));
      if (target === ownManifest) return;
      const inSrc = path.relative(src, target);
      if (inSrc.startsWith("..") || path.isAbsolute(inSrc)) {
        const other = path.relative(PACKAGES, target);
        const [into] = other.split(path.sep);
        return report(
          !other.startsWith("..") && into !== home && into
            ? `Import another package by its name, such as '@p2party/${into}', not by a path into its folder; '${specifier}' does not`
            : `@p2party/${home} imports nothing outside its src/ but its package.json, and never the store server or the tests; '${specifier}' does`,
        );
      }
      if (
        inSrc === "" ||
        (existsSync(target) && statSync(target).isDirectory())
      )
        return report(
          `Import a file, such as '${specifier}/index', not a folder; '${specifier}' is a folder`,
        );
    };

    return {
      Program(node) {
        if (!known)
          context.report({
            node,
            message: `packages/${home} is not one of the known packages: ${Object.keys(LAYERS).join(", ")} (docs/layers.md).`,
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
