// Type-check every package as an application sees it. Builds each package
// (`npm run dist` in every workspace), stages it as its release tarball lays
// it out (scripts/packageStage.mjs: the wallet's declarations are emitted
// from its JSDoc there), packs it, installs every tarball, with the other
// packages they depend on, into one small consumer project per module
// setting of RESOLUTIONS (scripts/packageDeclarations.mjs: bundler,
// preserve, node16, node18 under node16 and nodenext resolution, node20 and
// nodenext), with skipLibCheck off, and
// runs tsc on each package's consumer, its deliberate error
// (scripts/packageConsumers.mjs) and a default import of each entry, which
// must be refused: no entry has a default export. It also holds the import
// map each README shows to what the staged builds the CDN serves import
// (scripts/importMaps.mjs).
//
//   node scripts/checkConsumerTypes.mjs [package…]
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import { importMapProblems, projectReadmes } from "./importMaps.mjs";
import { consumers, wrongs } from "./packageConsumers.mjs";
import { RESOLUTIONS } from "./packageDeclarations.mjs";
import {
  PACKAGES,
  isBuilt,
  packageRoot,
  projectRoot,
  readManifest,
  stagePackage,
} from "./packageStage.mjs";

const tsc = path.join(projectRoot, "node_modules/typescript-native7/bin/tsc");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

const run = (command, args, options = {}) =>
  execFileSync(command, args, { stdio: "inherit", ...options });

/** Each entry of a manifest that ships declarations, as an application
 * imports it: "@p2party/session", "@p2party/session/identity"… */
const typedEntries = (manifest) =>
  Object.entries(manifest.exports)
    .filter(([, target]) => typeof target === "object" && target.types)
    .map(([subpath]) => `${manifest.name}${subpath.slice(1)}`);

/** One default import per line, of each of `entries`. */
const defaultImports = (entries) =>
  `${entries
    .map(
      (entry, line) =>
        `import entry${String(line)} from ${JSON.stringify(entry)};`,
    )
    .join("\n")}\nexport const entries = [${entries
    .map((_, line) => `entry${String(line)}`)
    .join(", ")}];\n`;

const typecheck = (dir, file) =>
  spawnSync(process.execPath, [tsc, "-p", path.join(dir, file)], {
    encoding: "utf8",
  });

// The packages that ship declarations: every one. The wallet ships its
// JavaScript as it is, with declarations emitted from its JSDoc.
const TYPED = PACKAGES.filter((name) =>
  Object.values(readManifest(name).exports ?? {}).some(
    (target) => typeof target === "object" && target?.types,
  ),
);
// The other packages the typed ones depend on (the wallet's ledger client,
// jose and qr), installed into each consumer as the lock file has them.
const THIRD_PARTY = [
  ...new Set(
    TYPED.flatMap((name) =>
      Object.keys(readManifest(name).dependencies ?? {}).filter(
        (dependency) =>
          !TYPED.some((typed) => dependency === `@p2party/${typed}`),
      ),
    ),
  ),
];
const selected = process.argv.slice(2);
for (const name of selected)
  if (!TYPED.includes(name)) throw new Error(`No typed package named ${name}`);
const checked = selected.length > 0 ? selected : TYPED;
for (const name of checked)
  if (!consumers[name]) throw new Error(`No consumer for @p2party/${name}`);

const work = mkdtempSync(path.join(tmpdir(), "p2party-consumer-types-"));
try {
  // Every package, as its release lays it out: a consumer of one package
  // installs the packages it uses too.
  const build = spawnSync(
    npm,
    ["run", "--silent", "dist", "--workspaces", "--if-present"],
    {
      cwd: projectRoot,
      env: { ...process.env, NODE_ENV: "production" },
      encoding: "utf8",
    },
  );
  if (build.status !== 0)
    throw new Error(
      `The package builds failed\n${build.stdout}${build.stderr}`,
    );
  mkdirSync(path.join(work, "packed"));
  const tarballs = {};
  for (const name of TYPED) {
    const stageRoot = path.join(work, "stage", name);
    stagePackage({
      name: `@p2party/${name}`,
      stageRoot,
      libDir: path.join(packageRoot(name), "lib"),
    });
    // npm 12 reports each packed package under its name.
    const { [`@p2party/${name}`]: packed } = JSON.parse(
      run(
        npm,
        [
          "pack",
          "--json",
          "--ignore-scripts",
          "--pack-destination",
          path.join(work, "packed"),
        ],
        {
          cwd: stageRoot,
          stdio: ["ignore", "pipe", "inherit"],
          encoding: "utf8",
        },
      ),
    );
    tarballs[name] = path.join(work, "packed", packed.filename);
  }

  let failed = false;
  // The packages the CDN serves: the wallet is on npm only.
  const staged = Object.fromEntries(
    TYPED.filter((name) => isBuilt(readManifest(name))).map((name) => [
      name,
      path.join(work, "stage", name),
    ]),
  );
  const maps = importMapProblems(projectReadmes(projectRoot, staged), staged);
  if (maps.length > 0) {
    failed = true;
    console.error(`The READMEs' import maps are stale:\n${maps.join("\n")}`);
  } else console.log("Every README's import map names what its page reaches");
  for (const [resolution, options] of Object.entries(RESOLUTIONS)) {
    const dir = path.join(work, resolution);
    for (const name of TYPED) {
      const installed = path.join(dir, "node_modules", "@p2party", name);
      mkdirSync(installed, { recursive: true });
      run("tar", [
        "-xzf",
        tarballs[name],
        "-C",
        installed,
        "--strip-components",
        "1",
      ]);
    }
    for (const dependency of THIRD_PARTY)
      cpSync(
        path.join(projectRoot, "node_modules", dependency),
        path.join(dir, "node_modules", dependency),
        { recursive: true, dereference: true },
      );
    writeFileSync(path.join(dir, "package.json"), '{ "type": "module" }\n');
    const compilerOptions = {
      ...options,
      target: "es2022",
      strict: true,
      noEmit: true,
      // Every declaration a package ships, and those of the packages it
      // installs, are checked as the application's own.
      skipLibCheck: false,
      lib: ["esnext", "dom", "dom.iterable"],
      types: [],
    };
    for (const name of checked) {
      const { version } = readManifest(name);
      const label = `${resolution}: @p2party/${name} ${version}`;
      writeFileSync(path.join(dir, `consumer-${name}.ts`), consumers[name]);
      writeFileSync(path.join(dir, `wrong-${name}.ts`), wrongs[name]);
      writeFileSync(
        path.join(dir, `default-${name}.ts`),
        defaultImports(typedEntries(readManifest(name))),
      );
      for (const file of [
        `consumer-${name}`,
        `wrong-${name}`,
        `default-${name}`,
      ])
        writeFileSync(
          path.join(dir, `tsconfig.${file}.json`),
          JSON.stringify({ compilerOptions, files: [`${file}.ts`] }),
        );

      const good = typecheck(dir, `tsconfig.consumer-${name}.json`);
      if (good.status !== 0) {
        failed = true;
        console.error(
          `${label}: the consumer does not type-check\n${good.stdout}${good.stderr}`,
        );
      } else console.log(`${label}: the consumer type-checks`);

      const bad = typecheck(dir, `tsconfig.wrong-${name}.json`);
      const expected = new RegExp(
        `wrong-${name}\\.ts\\(2,14\\): error TS2322`,
        "u",
      );
      if (bad.status === 0 || !expected.test(bad.stdout)) {
        failed = true;
        console.error(
          `${label}: the deliberate error was not reported\n${bad.stdout}${bad.stderr}`,
        );
      } else console.log(`${label}: the deliberate error is reported`);

      // No entry has a default export: a default import that type-checks
      // would fail in Node, so each one must be refused.
      const entries = typedEntries(readManifest(name));
      const refused = typecheck(dir, `tsconfig.default-${name}.json`);
      const accepted = entries.filter(
        (_, line) =>
          !new RegExp(
            `default-${name}\\.ts\\(${String(line + 1)},8\\): error TS1192`,
            "u",
          ).test(refused.stdout),
      );
      if (refused.status === 0 || accepted.length > 0) {
        failed = true;
        console.error(
          `${label}: a default import of ${accepted.join(", ")} type-checks\n${refused.stdout}${refused.stderr}`,
        );
      } else
        console.log(
          `${label}: a default import of each of its ${String(entries.length)} entries is refused`,
        );
    }
  }
  if (failed) process.exitCode = 1;
} finally {
  rmSync(work, { recursive: true, force: true });
}
