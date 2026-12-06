// The import maps the READMEs show, checked against what the packages'
// builds import. A page that loads the packages from the CDN maps every
// `@p2party` name it reaches; a map that misses one, or names another
// version than the release, fails in the browser. So each map must name
// exactly the names reachable from its entries, each at the URL the release
// serves it from (cdn.p2party.com/<package>@<version>/<file of lib/>).
//
// The walk reads the built files (lib/), as the CDN serves them: static and
// dynamic imports, and re-exports, followed through each package's exports.
// scripts/checkConsumerTypes.mjs runs it on the staged release of every
// package; tests/browser/importMaps.browser.mjs loads each map in Chromium.
import { readFileSync } from "node:fs";
import path from "node:path";

import { parseAst } from "rollup/parseAst";

import { CDN_ORIGIN } from "./releaseNames.mjs";

const HTML_BLOCK = /```html\n([\s\S]*?)```/gu;
const IMPORT_MAP = /<script type="importmap">([\s\S]*?)<\/script>/u;
const MODULE_SCRIPT = /<script type="module">([\s\S]*?)<\/script>/gu;

/**
 * Each HTML example of a README that carries an import map: the map's
 * imports, the module scripts after it, and the example as written.
 */
export const importMapsIn = (markdown) =>
  [...markdown.matchAll(HTML_BLOCK)]
    .map(([, html]) => ({ html, map: IMPORT_MAP.exec(html) }))
    .filter(({ map }) => map)
    .map(({ html, map }) => ({
      html,
      imports: JSON.parse(map[1]).imports,
      scripts: [...html.matchAll(MODULE_SCRIPT)].map(([, code]) => code),
    }));

/** Every node of an ESTree, depth first. */
function* nodes(node) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const child of node) yield* nodes(child);
    return;
  }
  if (typeof node.type === "string") yield node;
  for (const [key, value] of Object.entries(node))
    if (key !== "type" && value && typeof value === "object")
      yield* nodes(value);
}

/** The specifiers a module imports, statically or by import() of a
 * literal. */
export const importsOf = (code) => {
  const found = new Set();
  for (const node of nodes(parseAst(code))) {
    const source =
      node.type === "ImportDeclaration" ||
      node.type === "ExportAllDeclaration" ||
      (node.type === "ExportNamedDeclaration" && node.source)
        ? node.source
        : node.type === "ImportExpression"
          ? node.source
          : undefined;
    // A computed import() (the WASM loader's node:fs/promises, hidden from
    // bundlers) names nothing a map could.
    if (source?.type === "Literal" && typeof source.value === "string")
      found.add(source.value);
  }
  return found;
};

const P2PARTY = /^@p2party\/([a-z0-9-]+)(?:\/(.+))?$/u;
/** The file of lib/ an export names, or undefined. */
const exportTarget = (manifest, subpath) => {
  const entry = manifest.exports?.[subpath];
  const target = typeof entry === "string" ? entry : entry?.default;
  return typeof target === "string" && target.startsWith("./lib/")
    ? target.slice("./lib/".length)
    : undefined;
};

/**
 * The names a page reaches from `entries`, with the URL the CDN serves each
 * at: `{ map, problems }`. `packageRoots` gives the folder of each package
 * by its short name, holding its package.json and its built lib/.
 */
export function reachableMap(entries, packageRoots) {
  const map = {};
  const problems = [];
  const manifests = new Map();
  const manifestOf = (short) => {
    if (!manifests.has(short)) {
      const root = packageRoots[short];
      manifests.set(
        short,
        root
          ? JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"))
          : undefined,
      );
    }
    return manifests.get(short);
  };
  const walked = new Set();
  const walk = (short, file, from) => {
    const key = `${short}/${file}`;
    if (walked.has(key)) return;
    walked.add(key);
    if (!/\.m?js$/u.test(file)) return;
    const lib = path.join(packageRoots[short], "lib");
    let code;
    try {
      code = readFileSync(path.join(lib, file), "utf8");
    } catch {
      problems.push(
        `${from} imports lib/${file} of ${short}, which is missing`,
      );
      return;
    }
    for (const specifier of importsOf(code)) {
      if (specifier.startsWith("./") || specifier.startsWith("../")) {
        const target = path.posix.normalize(
          path.posix.join(path.posix.dirname(file), specifier),
        );
        if (target.startsWith("../"))
          problems.push(
            `${short}/lib/${file} imports ${specifier}, outside lib/`,
          );
        else walk(short, target, `${short}/lib/${file}`);
      } else if (specifier.startsWith("node:")) {
        // Read only where Node runs the module (the WASM file beside it).
      } else if (P2PARTY.test(specifier))
        visit(specifier, `${short}/lib/${file}`);
      else
        problems.push(
          `${short}/lib/${file} imports ${specifier}, which no import map can name`,
        );
    }
  };
  const visit = (specifier, from) => {
    const [, short, sub] = P2PARTY.exec(specifier) ?? [];
    const manifest = short && manifestOf(short);
    if (!manifest) {
      problems.push(
        `${from} imports ${specifier}, which is not a package here`,
      );
      return;
    }
    const file = exportTarget(manifest, sub ? `./${sub}` : ".");
    if (!file) {
      problems.push(
        `${from} imports ${specifier}, which ${short} does not export`,
      );
      return;
    }
    map[specifier] = `${CDN_ORIGIN}/${short}@${manifest.version}/${file}`;
    walk(short, file, specifier);
  };
  for (const entry of entries) visit(entry, "the page");
  return { map, problems };
}

/**
 * The entries a page may import from a package: each export that is a
 * module or a JSON module (not its WASM, worker or package.json), and not
 * one the package marks internal ("p2party"."internal"), which a page
 * reaches only through the package that uses it.
 */
export const moduleEntries = (short, packageRoots) => {
  const manifest = JSON.parse(
    readFileSync(path.join(packageRoots[short], "package.json"), "utf8"),
  );
  const internal = manifest.p2party?.internal ?? {};
  return Object.keys(manifest.exports ?? {})
    .filter((subpath) => subpath !== "./package.json")
    .filter((subpath) => !Object.hasOwn(internal, subpath))
    .filter((subpath) =>
      /\.(?:mjs|json)$/u.test(exportTarget(manifest, subpath) ?? ""),
    )
    .map((subpath) =>
      subpath === "."
        ? `@p2party/${short}`
        : `@p2party/${short}/${subpath.slice(2)}`,
    );
};

/**
 * What is wrong with the maps of these READMEs. Each README is
 * `{ file, text, entries? }`: a package's README maps all of that package's
 * `entries` and what they reach; a README without `entries` maps what its
 * own module scripts import.
 */
export function importMapProblems(readmes, packageRoots) {
  const problems = [];
  for (const { file, text, entries } of readmes) {
    const examples = importMapsIn(text);
    if (examples.length === 0) {
      problems.push(`${file} shows no import map`);
      continue;
    }
    for (const [index, { imports, scripts }] of examples.entries()) {
      const where = `${file}, import map ${index + 1}`;
      const imported = scripts.flatMap((code) => [...importsOf(code)]);
      for (const specifier of imported)
        if (!P2PARTY.test(specifier))
          problems.push(`${where}: its script imports ${specifier}`);
      const { map, problems: walk } = reachableMap(
        entries ?? imported.filter((specifier) => P2PARTY.test(specifier)),
        packageRoots,
      );
      problems.push(...walk.map((problem) => `${where}: ${problem}`));
      for (const [name, url] of Object.entries(map))
        if (!(name in imports))
          problems.push(`${where} misses ${name}: ${url}`);
        else if (imports[name] !== url)
          problems.push(
            `${where} maps ${name} to ${imports[name]}; the release serves it at ${url}`,
          );
      for (const name of Object.keys(imports))
        if (!(name in map))
          problems.push(
            `${where} maps ${name}, which nothing on the page reaches`,
          );
    }
  }
  return problems;
}

/** The READMEs of this project that show import maps: each package's that
 * the CDN serves, and the repository's. */
export const projectReadmes = (projectRoot, packageRoots) => [
  ...Object.keys(packageRoots).map((short) => ({
    file: `packages/${short}/README.md`,
    text: readFileSync(
      path.join(projectRoot, "packages", short, "README.md"),
      "utf8",
    ),
    entries: moduleEntries(short, packageRoots),
  })),
  {
    file: "README.md",
    text: readFileSync(path.join(projectRoot, "README.md"), "utf8"),
  },
];
