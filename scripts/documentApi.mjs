// List the public exports of each npm entry, following re-exports to their
// declarations. Using the compiler keeps type-only names and overloads visible.
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import ts from "typescript";

const root = path.resolve(import.meta.dirname, "..");
const read = (file) => readFileSync(file, "utf8");
const manifest = (folder) =>
  JSON.parse(read(path.join(folder, "package.json")));
const packages = manifest(root).workspaces.map((dir) => {
  const folder = path.join(root, dir);
  const pkg = manifest(folder);
  const entries = Object.entries(pkg.exports).flatMap(([subpath, target]) => {
    if (subpath === "./internal" || !target.types) return [];
    const file = path.resolve(
      folder,
      target["p2party-source"] ?? target.default,
    );
    const name = pkg.name + subpath.slice(1);
    return [{ name, file }];
  });
  return { folder, pkg, entries };
});

const config = ts.readConfigFile(path.join(root, "tsconfig.json"), read);
const { options } = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
const program = ts.createProgram({
  rootNames: packages.flatMap(({ entries }) => entries.map(({ file }) => file)),
  options: { ...options, allowJs: true, noEmit: true },
});
const checker = program.getTypeChecker();
const code = (str) => "`" + str.replaceAll("`", "'") + "`";
const compareName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

// The source links carry the exact declared types, defaults and overloads.
// Keep anonymous inferred object types from swamping the list of methods.
function calls(symbol, node) {
  const type = checker.getTypeOfSymbolAtLocation(symbol, node);
  return type.getCallSignatures().map((sig) => {
    const params = sig.getParameters().map((param) => {
      const decl = param.valueDeclaration;
      const optional = decl?.questionToken || decl?.initializer;
      const valueType = checker.typeToString(
        checker.getTypeOfSymbolAtLocation(param, decl ?? node),
        node,
      );
      const annotation =
        valueType.length <= 95 &&
        !valueType.includes("...") &&
        !valueType.includes("import(")
          ? ": " + valueType
          : "";
      const displayName =
        decl &&
        decl.name &&
        (ts.isObjectBindingPattern(decl.name) ||
          ts.isArrayBindingPattern(decl.name))
          ? decl.name.getText().replace(/\s+/gu, " ")
          : param.name;
      return (
        (decl?.dotDotDotToken ? "..." : "") +
        displayName +
        (optional ? "?" : "") +
        annotation
      );
    });
    const returns = checker.typeToString(sig.getReturnType(), node);
    const suffix =
      returns.length <= 95 &&
      !returns.includes("...") &&
      !returns.includes("import(")
        ? " → " + code(returns)
        : "";
    return { args: "(" + params.join(", ") + ")", suffix };
  });
}
function note(symbol) {
  return ts
    .displayPartsToString(symbol.getDocumentationComment(checker))
    .split(/\n\s*\n/u)[0]
    .replace(/\s+/gu, " ")
    .trim();
}
function reference(pkg, entries) {
  const short = pkg.name.split("/")[1];
  const base =
    "https://github.com/p2party/p2party-js/blob/" +
    short +
    "-v" +
    pkg.version +
    "/";
  const out = [
    "# " + pkg.name + " API",
    "",
    "[Package guide](README.md)",
    "",
    "Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.",
    "",
  ];
  for (const entry of entries) {
    const source = program.getSourceFile(entry.file);
    if (!source?.symbol) throw new Error("Missing module " + entry.file);
    const groups = new Map();
    for (const exposed of checker
      .getExportsOfModule(source.symbol)
      .sort(compareName)) {
      const target =
        exposed.flags & ts.SymbolFlags.Alias
          ? checker.getAliasedSymbol(exposed)
          : exposed;
      const node = target.valueDeclaration ?? target.declarations?.[0];
      if (!node)
        throw new Error(
          "Missing declaration of " + entry.name + ": " + exposed.name,
        );
      const file = node.getSourceFile();
      const relative = path
        .relative(root, file.fileName)
        .split(path.sep)
        .join("/");
      const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
      const sourceUrl = base + relative + "#L" + line;
      const methods = calls(target, node);
      const isType = !(target.flags & ts.SymbolFlags.Value);
      const group = ts.isClassDeclaration(node)
        ? "Classes"
        : methods.length
          ? "Functions"
          : isType
            ? "Types"
            : "Values";
      if (!groups.has(group)) groups.set(group, []);
      const lines = groups.get(group);
      const link = (label) => "[" + code(label) + "](" + sourceUrl + ")";
      const desc = note(target);
      if (methods.length) {
        for (const { args, suffix } of methods)
          lines.push("- " + link(exposed.name + args) + suffix);
      } else lines.push("- " + link(exposed.name));
      if (desc) lines.push("  " + desc);
      if (isType || ts.isClassDeclaration(node)) {
        const type = checker.getDeclaredTypeOfSymbol(target);
        for (const member of type.getProperties()) {
          const decl = member.valueDeclaration ?? member.declarations?.[0];
          if (
            !decl ||
            decl.getSourceFile() !== file ||
            decl.name?.kind === ts.SyntaxKind.PrivateIdentifier ||
            ts.getCombinedModifierFlags(decl) &
              (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)
          )
            continue;
          for (const m of calls(member, decl))
            lines.push("  - " + code(member.name + m.args) + m.suffix);
        }
      }
    }
    out.push("## " + code(entry.name), "");
    for (const group of ["Functions", "Classes", "Values", "Types"]) {
      if (groups.has(group))
        out.push("### " + group, "", ...groups.get(group), "");
    }
  }
  return out.join("\n");
}

for (const { folder, pkg, entries } of packages) {
  const file = path.join(folder, "API.md");
  const contents = reference(pkg, entries);
  if (process.argv.includes("--check")) {
    if (read(file) !== contents)
      throw new Error("Run npm run docs:api to update " + pkg.name);
  } else writeFileSync(file, contents);
}
