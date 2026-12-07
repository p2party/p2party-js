// The declarations a package ships, from the build to the tarball:
// - writeModuleDeclarations, run by the build (scripts/rollupPackage.mjs),
//   makes every declaration an ES module one (.d.mts);
// - preparePackageDeclarations, run when a package is staged
//   (scripts/packageStage.mjs), keeps those its exports reach and refuses one
//   that TypeScript would read as CommonJS;
// - validatePackageDeclarations, run on the packed tarball
//   (scripts/buildRelease.mjs), type-checks an application of it under every
//   resolution of RESOLUTIONS, with skipLibCheck off.
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import ts from "typescript";

/**
 * The module settings an application may type-check the packages under,
 * each with skipLibCheck off: every one must accept every declaration a
 * package ships (scripts/checkConsumerTypes.mjs checks them with
 * TypeScript 7, validatePackageDeclarations with the TypeScript the release
 * tooling uses).
 */
export const RESOLUTIONS = {
  bundler: { module: "esnext", moduleResolution: "bundler" },
  preserve: { module: "preserve", moduleResolution: "bundler" },
  node16: { module: "node16", moduleResolution: "node16" },
  node18: { module: "node18", moduleResolution: "node16" },
  "node18-nodenext": { module: "node18", moduleResolution: "nodenext" },
  node20: { module: "node20", moduleResolution: "nodenext" },
  nodenext: { module: "nodenext", moduleResolution: "nodenext" },
};

const isDeclaration = (file) => /\.d\.[cm]?ts$/u.test(file);
const inside = (root, file) => {
  const relative = path.relative(root, file);
  return (
    !path.isAbsolute(relative) &&
    relative !== ".." &&
    !relative.startsWith(`..${path.sep}`)
  );
};
const declarations = (root) =>
  readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(root, entry.name);
    return entry.isDirectory()
      ? declarations(file)
      : isDeclaration(file)
        ? [file]
        : [];
  });
const exportTargets = (value) =>
  typeof value === "string"
    ? [value]
    : value && typeof value === "object"
      ? Object.values(value).flatMap(exportTargets)
      : [];

const compilerOptions = {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  lib: ["lib.es2022.d.ts", "lib.dom.d.ts"],
  types: [],
  strict: true,
  // Every declaration of the packages is checked; TypeScript's own standard
  // library is not, which keeps the check of seven resolutions to about a
  // second.
  skipLibCheck: false,
  skipDefaultLibCheck: true,
  noEmit: true,
};

/** compilerOptions under one resolution of RESOLUTIONS. */
const resolutionOptions = (resolution) => {
  const { options, errors } = ts.convertCompilerOptionsFromJson(
    RESOLUTIONS[resolution],
    "/",
  );
  if (errors.length > 0)
    throw new Error(
      `TypeScript ${ts.version} refuses the ${resolution} resolution: ${ts.flattenDiagnosticMessageText(errors[0].messageText, "\n")}`,
    );
  return { ...compilerOptions, ...options };
};

/** A relative specifier's text without its extension: "./a.js" is "./a". */
const stemOf = (specifier) => specifier.replace(/\.[cm]?[jt]s$/u, "");

/**
 * Make every declaration under `libRoot` an ES module declaration. A package
 * without "type": "module" has its .d.ts files read as CommonJS by
 * TypeScript under Node16 and later resolution, which then refuses their
 * imports of the other packages' ES module declarations (TS1479, TS1541,
 * TS1542) and accepts a default import that Node refuses. Each X.d.ts
 * becomes X.d.mts, an ES module whatever package.json says, and each
 * relative specifier in it names the .mjs of what it reaches, as an ES
 * module import must: "./x" becomes "./x.mjs" and "./dir" "./dir/index.mjs",
 * which TypeScript reads as ./x.d.mts and ./dir/index.d.mts. A reference
 * path follows its file, and so does a declaration map. A relative
 * specifier that reaches no declaration of `libRoot` stops the build.
 *
 * Only the specifiers change: the types are those TypeScript emitted.
 */
export const writeModuleDeclarations = (libRoot) => {
  libRoot = path.resolve(libRoot);
  const files = declarations(libRoot);
  const known = new Set(files);
  const moduleSpecifier = (specifier, file) => {
    const stem = stemOf(specifier);
    const base = path.resolve(path.dirname(file), stem);
    for (const suffix of ["", "/index"])
      for (const extension of [".d.ts", ".d.mts"])
        if (known.has(`${base}${suffix}${extension}`))
          return `${stem}${suffix}.mjs`;
    throw new Error(
      `${path.relative(libRoot, file)} imports ${specifier}, which is no declaration of ${libRoot}`,
    );
  };
  for (const file of files.filter((name) => name.endsWith(".d.ts"))) {
    const text = readFileSync(file, "utf8");
    const source = ts.createSourceFile(
      file,
      text,
      ts.ScriptTarget.Latest,
      true,
    );
    const edits = [];
    const relative = (literal) => {
      if (literal && ts.isStringLiteralLike(literal) && literal.text[0] === ".")
        edits.push({
          start: literal.getStart(source) + 1,
          end: literal.getEnd() - 1,
          text: moduleSpecifier(literal.text, file),
        });
    };
    const visit = (node) => {
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node))
        relative(node.moduleSpecifier);
      else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument))
        relative(node.argument.literal);
      else if (ts.isModuleDeclaration(node)) relative(node.name);
      else if (ts.isExternalModuleReference(node))
        throw new Error(
          `${path.relative(libRoot, file)} uses import = require(), which an ES module declaration cannot`,
        );
      ts.forEachChild(node, visit);
    };
    visit(source);
    for (const reference of source.referencedFiles) {
      const target = path.resolve(path.dirname(file), reference.fileName);
      if (target.endsWith(".d.ts") && known.has(target))
        edits.push({
          start: reference.pos,
          end: reference.end,
          text: reference.fileName.replace(/\.d\.ts$/u, ".d.mts"),
        });
    }
    let written = text;
    for (const { start, end, text: replacement } of edits.sort(
      (a, b) => b.start - a.start,
    ))
      written = written.slice(0, start) + replacement + written.slice(end);
    const name = path.basename(file, ".d.ts");
    const map = `${file}.map`;
    if (existsSync(map)) {
      written = written.replace(
        new RegExp(`(//# sourceMappingURL=)${name}\\.d\\.ts\\.map(\\s*)$`, "u"),
        `$1${name}.d.mts.map$2`,
      );
      const sourceMap = JSON.parse(readFileSync(map, "utf8"));
      sourceMap.file = `${name}.d.mts`;
      writeFileSync(
        path.join(path.dirname(file), `${name}.d.mts.map`),
        JSON.stringify(sourceMap),
      );
      rmSync(map);
    }
    writeFileSync(path.join(path.dirname(file), `${name}.d.mts`), written);
    rmSync(file);
  }
};

/**
 * The declarations of the package at `packageRoot` that TypeScript reads as
 * CommonJS: each .d.cts, and each .d.ts unless package.json says
 * "type": "module".
 */
export const commonJsDeclarations = (packageRoot) =>
  commonJsAmong(packageRoot, declarations(packageRoot));

const commonJsAmong = (packageRoot, files) => {
  const { type } = JSON.parse(
    readFileSync(path.join(packageRoot, "package.json"), "utf8"),
  );
  return files
    .filter(
      (file) =>
        file.endsWith(".d.cts") ||
        (file.endsWith(".d.ts") && type !== "module"),
    )
    .map((file) => path.relative(packageRoot, file).split(path.sep).join("/"))
    .sort();
};

const refuseCommonJs = (files) => {
  if (files.length > 0)
    throw new Error(
      `TypeScript reads ${files.join(", ")} as CommonJS, and under Node16 or later resolution refuses its imports of ES module declarations; a package without "type": "module" ships .d.mts declarations only (scripts/rollupPackage.mjs)`,
    );
};

/**
 * Keep the declarations the package's exports reach, under lib/, and remove
 * the rest. A declaration TypeScript would read as CommonJS stops it, before
 * anything is removed.
 */
export const preparePackageDeclarations = ({ packageRoot }) => {
  const libRoot = path.join(packageRoot, "lib");
  const pkg = JSON.parse(
    readFileSync(path.join(packageRoot, "package.json"), "utf8"),
  );
  if (pkg.typesVersions)
    throw new Error(
      "Declaration pruning must account for typesVersions before enabling it",
    );
  const roots = [...exportTargets(pkg.exports), pkg.types, pkg.typings]
    .filter((target) => typeof target === "string" && isDeclaration(target))
    .map((target) => path.resolve(packageRoot, target));
  if (roots.length === 0)
    throw new Error("Package has no public declaration entry points");
  const retained = new Set();
  const visit = (file) => {
    if (!inside(libRoot, file) || !isDeclaration(file))
      throw new Error(
        `Public declaration escapes the packaged lib tree: ${file}`,
      );
    if (retained.has(file)) return;
    if (!existsSync(file))
      throw new Error(`Missing public declaration: ${file}`);
    retained.add(file);
    const info = ts.preProcessFile(readFileSync(file, "utf8"), true, true);
    for (const reference of info.referencedFiles)
      visit(path.resolve(path.dirname(file), reference.fileName));
    for (const reference of info.importedFiles) {
      const specifier = reference.fileName;
      const resolved = ts.resolveModuleName(
        specifier,
        file,
        compilerOptions,
        ts.sys,
      ).resolvedModule;
      if (resolved && inside(libRoot, resolved.resolvedFileName)) {
        visit(resolved.resolvedFileName);
      } else if (specifier.startsWith(".")) {
        throw new Error(
          `Unresolved or unpackaged declaration import ${specifier} in ${file}`,
        );
      }
    }
    for (const reference of info.typeReferenceDirectives) {
      const resolved = ts.resolveTypeReferenceDirective(
        reference.fileName,
        file,
        compilerOptions,
        ts.sys,
      ).resolvedTypeReferenceDirective;
      if (resolved && inside(libRoot, resolved.resolvedFileName))
        visit(resolved.resolvedFileName);
      else if (reference.fileName.startsWith("."))
        throw new Error(
          `Unresolved declaration type reference ${reference.fileName} in ${file}`,
        );
    }
  };
  for (const root of roots) visit(root);
  // Compute and validate the entire closure before deleting anything.
  refuseCommonJs(commonJsAmong(packageRoot, [...retained]));
  const removed = declarations(libRoot).filter((file) => !retained.has(file));
  const removedBytes = removed.reduce(
    (sum, file) => sum + readFileSync(file).byteLength,
    0,
  );
  for (const file of removed) rmSync(file);
  return {
    retained: [...retained]
      .map((file) => path.relative(packageRoot, file).split(path.sep).join("/"))
      .sort(),
    removed: removed.length,
    removedBytes,
  };
};

/**
 * Type-check `consumer`, an application's source (an ES module), against an
 * extracted package and the packages it installs, under each resolution of
 * RESOLUTIONS with skipLibCheck off, without access to the checkout's
 * development types: the compiler reads only the consumer's folder and the
 * standard library. A declaration of the package that TypeScript reads as
 * CommonJS stops it first.
 *
 * @param {object} options
 * @param {string} options.packageRoot the extracted package
 * @param {string} options.packageName the name it is installed under
 * @param {Record<string, string>} [options.dependencyRoots] each installed
 *   dependency by name, as the release installs it
 * @param {string} options.consumer the application's TypeScript source
 * @param {string} options.projectRoot the checkout, for @types/emscripten
 * @param {string} options.consumerRoot a folder to create for the check
 */
export const validatePackageDeclarations = ({
  packageRoot,
  packageName,
  dependencyRoots = {},
  consumer,
  projectRoot,
  consumerRoot,
}) => {
  refuseCommonJs(commonJsDeclarations(packageRoot));
  mkdirSync(consumerRoot);
  consumerRoot = realpathSync(consumerRoot);
  writeFileSync(
    path.join(consumerRoot, "package.json"),
    '{ "type": "module" }\n',
  );
  const modules = path.join(consumerRoot, "node_modules");
  mkdirSync(modules);
  for (const [name, root] of [
    [packageName, packageRoot],
    ...Object.entries(dependencyRoots),
  ])
    cpSync(root, path.join(modules, ...name.split("/")), {
      recursive: true,
      // An installed package's own node_modules could expose development
      // types; each runtime dependency is passed by name instead.
      filter: (source) =>
        source === root || path.basename(source) !== "node_modules",
    });
  const fixture = path.join(consumerRoot, "consumer.ts");
  writeFileSync(fixture, consumer);
  const standardLibRoot = path.dirname(
    ts.getDefaultLibFilePath(compilerOptions),
  );
  const allowed = (file) =>
    inside(consumerRoot, file) || inside(standardLibRoot, file);
  const host = ts.createCompilerHost(compilerOptions);
  host.fileExists = (file) => allowed(file) && ts.sys.fileExists(file);
  host.readFile = (file) => (allowed(file) ? ts.sys.readFile(file) : undefined);
  host.directoryExists = (directory) =>
    allowed(directory) && ts.sys.directoryExists(directory);
  host.getCurrentDirectory = () => consumerRoot;
  host.getSourceFile = (file, languageVersion) => {
    const source = host.readFile(file);
    return source === undefined
      ? undefined
      : ts.createSourceFile(file, source, languageVersion);
  };
  const check = (ambientTypes) => {
    for (const resolution of Object.keys(RESOLUTIONS)) {
      const program = ts.createProgram(
        [fixture],
        { ...resolutionOptions(resolution), types: ambientTypes },
        host,
      );
      const diagnostics = ts.getPreEmitDiagnostics(program);
      if (diagnostics.length)
        throw new Error(
          `Under ${resolution} resolution:\n${ts.formatDiagnostics(
            diagnostics,
            {
              getCanonicalFileName: (file) => file,
              getCurrentDirectory: () => consumerRoot,
              getNewLine: () => "\n",
            },
          )}`,
        );
      for (const file of program.getSourceFiles())
        if (!allowed(file.fileName))
          throw new Error(
            `Consumer resolved an unpackaged development file: ${file.fileName}`,
          );
    }
  };
  check([]);
  // Also prove coexistence with the optional global upstream types: SDK types
  // are module-scoped and must not redeclare EmscriptenModuleFactory globally.
  const emscriptenTypes = path.join(modules, "@types", "emscripten");
  mkdirSync(path.dirname(emscriptenTypes), { recursive: true });
  cpSync(
    path.join(projectRoot, "node_modules", "@types", "emscripten"),
    emscriptenTypes,
    { recursive: true },
  );
  writeFileSync(
    fixture,
    readFileSync(fixture, "utf8") +
      `
declare const upstream: EmscriptenModule;
void upstream;
`,
  );
  check(["emscripten"]);
};
