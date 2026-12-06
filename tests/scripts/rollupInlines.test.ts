// A library a package's build inlines ("p2party"."inlines" of its
// package.json) goes into the one worker it names, and into nothing else:
// scripts/rollupPackage.mjs refuses an entry that imports it, a worker that
// imports a library not inlined into it, and an "into" that names no worker.
// Each case builds a small package with the real build in its own folder;
// scripts/rollupPackage.mjs empties its output folder when it loads, so it
// is only ever loaded in a child process, with the output set to that
// folder. tests/layers.test.ts holds the sources to the same rule.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "../..");
let work: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "p2party-rollup-inlines-"));
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

type Built = { worker?: string; entry?: string; config?: string };

/** Build a package whose worker and entry hold `worker` and `entry`, with
 * "idb" inlined into `into`. */
const build = (
  name: string,
  { worker, entry, into }: { worker: string; entry: string; into?: string },
) => {
  const folder = join(work, name);
  mkdirSync(join(folder, "src"), { recursive: true });
  symlinkSync(join(ROOT, "node_modules"), join(folder, "node_modules"));
  writeFileSync(
    join(folder, "package.json"),
    JSON.stringify({
      name: `@p2party/${name}`,
      p2party: { inlines: { idb: { into, reason: "a test" } } },
    }),
  );
  writeFileSync(
    join(folder, "tsconfig.build.json"),
    JSON.stringify({
      compilerOptions: {
        target: "es2024",
        module: "esnext",
        moduleResolution: "bundler",
        strict: true,
        skipLibCheck: true,
        types: [],
        rootDir: "src",
      },
      include: ["src"],
    }),
  );
  writeFileSync(join(folder, "src", "worker.ts"), worker);
  writeFileSync(join(folder, "src", "entry.ts"), entry);
  const script = `
const { packageConfig } = await import(${JSON.stringify(join(ROOT, "scripts", "rollupPackage.mjs"))});
const { rollup } = await import("rollup");
const built = {};
let configs;
try {
  configs = packageConfig({
    entries: { entry: "src/entry.ts" },
    workers: [{ input: "src/worker.ts", file: "worker.js", format: "es" }],
  });
} catch (error) {
  built.config = error.message;
}
for (const [name, config] of configs ? [["worker", configs[0]], ["entry", configs[1]]] : []) {
  try {
    const bundle = await rollup({ ...config, onwarn: () => {} });
    await bundle.write(config.output);
    await bundle.close();
    built[name] = "built";
  } catch (error) {
    built[name] = error.message;
  }
}
console.log(JSON.stringify(built));
`;
  const result = spawnSync("node", ["--input-type=module", "-e", script], {
    cwd: folder,
    encoding: "utf8",
    env: { ...process.env, P2PARTY_OUTPUT_DIR: join(folder, "out") },
  });
  if (result.status !== 0) throw new Error(result.stderr);
  return {
    built: JSON.parse(result.stdout.trim().split("\n").at(-1)!) as Built,
    out: join(folder, "out"),
  };
};

describe("a library a build inlines goes into its worker alone", () => {
  test("the worker it names bundles it, and the entry does not", () => {
    const { built, out } = build("named", {
      worker:
        'import { deleteDB } from "idb";\nexport const remove = deleteDB;\n',
      entry: "export const entry = 1;\n",
      into: "src/worker.ts",
    });
    expect(built).toEqual({ worker: "built", entry: "built" });
    expect(readFileSync(join(out, "worker.js"), "utf8")).toContain(
      "deleteDatabase",
    );
    expect(readFileSync(join(out, "entry.mjs"), "utf8")).not.toContain(
      "deleteDatabase",
    );
  });

  test("an entry that imports it is refused", () => {
    const { built } = build("entry", {
      worker:
        'import { deleteDB } from "idb";\nexport const remove = deleteDB;\n',
      entry: 'import { openDB } from "idb";\nexport const open = openDB;\n',
      into: "src/worker.ts",
    });
    expect(built.worker).toBe("built");
    expect(built.entry).toContain(
      "src/entry.ts imports idb, which the build inlines into the worker src/worker.ts alone; no entry bundles it",
    );
  });

  test("a worker that imports a library not inlined into it is refused", () => {
    const { built } = build("other", {
      worker: 'import { encodeQR } from "qr";\nexport const code = encodeQR;\n',
      entry: "export const entry = 1;\n",
      into: "src/worker.ts",
    });
    expect(built.worker).toContain(
      `worker.js is bundled whole, and inlines only the libraries package.json's "p2party"."inlines" names for src/worker.ts; qr is not one`,
    );
  });

  test.each([
    ["a file that is not a worker", "src/entry.ts"],
    ["no file", undefined],
  ])("inlining into %s is refused", (_, into) => {
    const { built } = build(`into-${into ?? "none"}`.replace(/\W/gu, "-"), {
      worker: "export const worker = 1;\n",
      entry: "export const entry = 1;\n",
      into,
    });
    expect(built).toEqual({
      config: `package.json inlines idb into ${into ?? "no worker"}, which is not a worker of this build (src/worker.ts)`,
    });
  });
});
