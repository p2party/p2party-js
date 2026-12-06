// The README import maps are held to what the builds import
// (scripts/importMaps.mjs). Two small packages stand in for the real ones:
// `a`, whose entry reaches `b`'s subpath only through a lazy chunk, and `b`.
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

// @ts-expect-error: a script of the repository, not a typed module
import * as maps from "../../scripts/importMaps.mjs";

const { importMapProblems, importMapsIn, moduleEntries } = maps as {
  importMapProblems: (
    readmes: { file: string; text: string; entries?: string[] }[],
    roots: Record<string, string>,
  ) => string[];
  importMapsIn: (
    markdown: string,
  ) => { imports: Record<string, string>; scripts: string[] }[];
  moduleEntries: (short: string, roots: Record<string, string>) => string[];
};

const work = mkdtempSync(path.join(tmpdir(), "p2party-import-maps-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));
const write = (file: string, text: string) => {
  mkdirSync(path.dirname(path.join(work, file)), { recursive: true });
  writeFileSync(path.join(work, file), text);
};
write(
  "a/package.json",
  JSON.stringify({
    name: "@p2party/a",
    version: "1.2.0",
    exports: {
      ".": { types: "./lib/index.d.ts", default: "./lib/a.mjs" },
      "./worker.js": { default: "./lib/worker.js" },
      "./package.json": "./package.json",
    },
  }),
);
write(
  "a/lib/a.mjs",
  'import{b}from"@p2party/b";export const later=()=>import("./later.mjs");export{b};',
);
write("a/lib/later.mjs", 'export*from"@p2party/b/sub";');
write(
  "b/package.json",
  JSON.stringify({
    name: "@p2party/b",
    version: "0.3.1",
    exports: {
      ".": { default: "./lib/b.mjs" },
      "./sub": { default: "./lib/sub.mjs" },
      "./list.json": { default: "./lib/list.json" },
      "./internal": { default: "./lib/internal.mjs" },
    },
    p2party: {
      internal: { "./internal": { for: ["@p2party/a"], reason: "a test" } },
    },
  }),
);
write("b/lib/b.mjs", "export const b=1;");
write("b/lib/internal.mjs", "export const internal=1;");
write(
  "b/lib/sub.mjs",
  'import list from"./list.json"with{type:"json"};export{list};',
);
write("b/lib/list.json", "[]");
const roots = { a: path.join(work, "a"), b: path.join(work, "b") };

const readme = (imports: Record<string, string>, script = "") =>
  [
    "# a",
    "",
    "```html",
    '<script type="importmap">',
    JSON.stringify({ imports }, null, 2),
    "</script>",
    '<script type="module">',
    script,
    "</script>",
    "```",
  ].join("\n");
const complete = {
  "@p2party/a": "https://cdn.p2party.com/a@1.2.0/a.mjs",
  "@p2party/b": "https://cdn.p2party.com/b@0.3.1/b.mjs",
  "@p2party/b/sub": "https://cdn.p2party.com/b@0.3.1/sub.mjs",
};
const check = (imports: Record<string, string>) =>
  importMapProblems(
    [
      {
        file: "a/README.md",
        text: readme(imports),
        entries: moduleEntries("a", roots),
      },
    ],
    roots,
  );

describe("the import maps of the READMEs", () => {
  test("a package's entries are its modules, not its worker, manifest or internal entry", () => {
    expect(moduleEntries("a", roots)).toEqual(["@p2party/a"]);
    expect(moduleEntries("b", roots)).toEqual([
      "@p2party/b",
      "@p2party/b/sub",
      "@p2party/b/list.json",
    ]);
  });

  test("a map of everything the entries reach, at the release's URLs, passes", () => {
    expect(check(complete)).toEqual([]);
    const [example] = importMapsIn(readme(complete, 'import "@p2party/a";'));
    expect(example!.imports).toEqual(complete);
    expect(example!.scripts.map((code) => code.trim())).toEqual([
      'import "@p2party/a";',
    ]);
  });

  test("a name reached only through a lazy chunk is still required", () => {
    const { "@p2party/b/sub": _, ...missing } = complete;
    expect(check(missing)).toEqual([
      "a/README.md, import map 1 misses @p2party/b/sub: https://cdn.p2party.com/b@0.3.1/sub.mjs",
    ]);
  });

  test("a map left at an earlier version is stale", () => {
    expect(
      check({
        ...complete,
        "@p2party/b": "https://cdn.p2party.com/b@0.3.0/b.mjs",
      }),
    ).toEqual([
      "a/README.md, import map 1 maps @p2party/b to https://cdn.p2party.com/b@0.3.0/b.mjs; the release serves it at https://cdn.p2party.com/b@0.3.1/b.mjs",
    ]);
  });

  test("a name the page never reaches is refused", () => {
    expect(
      check({
        ...complete,
        "@p2party/b/list.json": "https://cdn.p2party.com/b@0.3.1/list.json",
      }),
    ).toEqual([
      "a/README.md, import map 1 maps @p2party/b/list.json, which nothing on the page reaches",
    ]);
  });

  test("a README without entries maps what its own script imports", () => {
    const text = readme(
      {
        "@p2party/b/sub": "https://cdn.p2party.com/b@0.3.1/sub.mjs",
      },
      'import { list } from "@p2party/b/sub";',
    );
    expect(importMapProblems([{ file: "README.md", text }], roots)).toEqual([]);
    expect(
      importMapProblems(
        [{ file: "README.md", text: text.replaceAll("b/sub", "b/nope") }],
        roots,
      ),
    ).toEqual([
      "README.md, import map 1: the page imports @p2party/b/nope, which b does not export",
      "README.md, import map 1 maps @p2party/b/nope, which nothing on the page reaches",
    ]);
  });

  test("a build that imports a package no map can name is reported", () => {
    write("b/lib/b.mjs", 'import"left-pad";export const b=1;');
    try {
      expect(check(complete)).toEqual([
        "a/README.md, import map 1: b/lib/b.mjs imports left-pad, which no import map can name",
      ]);
    } finally {
      write("b/lib/b.mjs", "export const b=1;");
    }
  });

  test("a README with no map fails", () => {
    expect(
      importMapProblems(
        [{ file: "x/README.md", text: "# x\n", entries: [] }],
        roots,
      ),
    ).toEqual(["x/README.md shows no import map"]);
  });
});
