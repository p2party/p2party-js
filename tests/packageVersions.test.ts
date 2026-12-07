// Each package says its own version: VERSION of its main entry is the
// version of its package.json.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "..");
const PACKAGES = (
  JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    workspaces: string[];
  }
).workspaces.map((workspace) => workspace.replace(/^packages\//u, ""));

describe("VERSION", () => {
  test.each(PACKAGES)("@p2party/%s exports its own version", async (name) => {
    const { version } = JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    ) as { version: string };
    const entry = (await import(`@p2party/${name}`)) as { VERSION?: unknown };
    expect(entry.VERSION).toBe(version);
  });
});

// release:pack imports every entry of a package as an application does and
// checks the names it must export (scripts/packageConsumers.mjs): an entry
// the table leaves out would stop the release.
const { publicNames } = (await import(
  // @ts-expect-error: a script of the repository, not a typed module
  "../scripts/packageConsumers.mjs"
)) as { publicNames: Record<string, Record<string, string[]>> };
describe("the release check's public names", () => {
  const targets = (value: unknown): string[] =>
    typeof value === "string"
      ? [value]
      : Object.values(value ?? {}).flatMap(targets);

  test.each(PACKAGES)(
    "every JavaScript entry of @p2party/%s is listed, its main entry with VERSION",
    (name) => {
      const { exports } = JSON.parse(
        readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
      ) as { exports: Record<string, unknown> };
      const entries = Object.keys(exports).filter((subpath) =>
        targets(exports[subpath]).some((target) => /\.m?js$/u.test(target)),
      );
      expect(Object.keys(publicNames[name] ?? {}).sort()).toEqual(
        entries.sort(),
      );
      expect(publicNames[name]?.["."]).toContain("VERSION");
    },
  );
});

// Each package is published to npm from its release tarball: public, from
// this repository's folder of it, naming the packages it uses by the exact
// version npm holds.
describe("the published manifest", () => {
  type Manifest = {
    name: string;
    version: string;
    private?: boolean;
    publishConfig?: { access?: string };
    repository?: { type?: string; url?: string; directory?: string };
    dependencies?: Record<string, string>;
  };
  const manifest = (name: string) =>
    JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    ) as Manifest;

  test.each(PACKAGES)("@p2party/%s is public, from its folder", (name) => {
    const { private: hidden, publishConfig, repository } = manifest(name);
    expect(hidden).toBeUndefined();
    expect(publishConfig).toEqual({ access: "public" });
    expect(repository).toEqual({
      type: "git",
      url: "git+https://github.com/p2party/p2party-js.git",
      directory: `packages/${name}`,
    });
  });

  // A worker starts from a blob URL, so the entry that starts it carries its
  // text (scripts/rollupPackage.mjs): a file of it would ship it twice.
  test.each(PACKAGES)("@p2party/%s ships no worker file", (name) => {
    const { exports, files } = JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    ) as { exports: Record<string, unknown>; files?: string[] };
    const shipped = [...(files ?? []), ...JSON.stringify(exports).split('"')];
    expect(shipped.filter((file) => /worker\.js$/u.test(file))).toEqual([]);
  });

  test.each(PACKAGES)(
    "@p2party/%s names each package of this repository by its exact version",
    (name) => {
      for (const [dependency, wanted] of Object.entries(
        manifest(name).dependencies ?? {},
      )) {
        const used = dependency.replace(/^@p2party\//u, "");
        if (dependency === used || !PACKAGES.includes(used)) continue;
        expect([dependency, wanted]).toEqual([
          dependency,
          manifest(used).version,
        ]);
      }
    },
  );
});

// Under Node16 and later resolution, TypeScript reads a .d.ts of a package
// without "type": "module" as CommonJS: it accepts a default import that
// Node then refuses, and refuses the .d.ts's imports of the other packages,
// which are ES modules. Every declaration a package ships is an .d.mts,
// an ES module declaration, which the build writes in place of each .d.ts
// (scripts/rollupPackage.mjs); package.json ships no other. The wallet,
// which ships its JavaScript as it is, names the declarations emitted from
// its JSDoc in types/ (scripts/packageStage.mjs).
describe("the declarations an entry names", () => {
  test.each(PACKAGES)(
    "@p2party/%s ships ES module declarations only",
    (name) => {
      const { files } = JSON.parse(
        readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
      ) as { files: string[] };
      expect(files.filter((pattern) => /\.d\.[ct]s$/u.test(pattern))).toEqual(
        [],
      );
    },
  );

  test.each(PACKAGES)("@p2party/%s names ES module declarations", (name) => {
    const { exports } = JSON.parse(
      readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
    ) as { exports: Record<string, unknown> };
    for (const [subpath, target] of Object.entries(exports)) {
      if (typeof target !== "object" || target === null) continue;
      const { types } = target as { types?: string };
      if (types === undefined) continue;
      expect([subpath, types]).toEqual([
        subpath,
        name === "wallet"
          ? expect.stringMatching(/^\.\/types\/[\w/-]+\.d\.mts$/u)
          : expect.stringMatching(/^\.\/lib\/[\w/]+\.d\.mts$/u),
      ]);
    }
  });

  test.each(PACKAGES)(
    "every module entry of @p2party/%s names its declarations",
    (name) => {
      const { exports } = JSON.parse(
        readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
      ) as { exports: Record<string, unknown> };
      const untyped = Object.entries(exports)
        .filter(([, target]) => {
          // A module entry: its file is JavaScript, not WASM or JSON.
          const file =
            typeof target === "string"
              ? target
              : (target as { default?: string }).default;
          return (
            /\.m?js$/u.test(file ?? "") &&
            (typeof target === "string" || !("types" in (target as object)))
          );
        })
        .map(([subpath]) => subpath);
      expect(untyped).toEqual([]);
    },
  );
});

// An entry a package marks internal ("p2party"."internal") is for the
// packages it names, and may change in any release: its manifest says so,
// and so does the comment at the top of its source, which ships in its
// declarations.
describe("an internal entry", () => {
  const NOT_SEMVER = /not covered by semver/iu;
  test.each(PACKAGES)(
    "of @p2party/%s says it is not covered by semver",
    (name) => {
      const manifest = JSON.parse(
        readFileSync(join(ROOT, "packages", name, "package.json"), "utf8"),
      ) as {
        exports: Record<string, { "p2party-source"?: string }>;
        p2party?: { internal?: Record<string, { reason?: string }> };
      };
      for (const [subpath, { reason }] of Object.entries(
        manifest.p2party?.internal ?? {},
      )) {
        expect([subpath, reason]).toEqual([
          subpath,
          expect.stringMatching(NOT_SEMVER),
        ]);
        const source = manifest.exports[subpath]?.["p2party-source"];
        expect([subpath, source]).toEqual([subpath, expect.any(String)]);
        const comment = /^\/\*\*[\s\S]*?\*\//u.exec(
          readFileSync(join(ROOT, "packages", name, source!), "utf8"),
        )?.[0];
        expect([subpath, comment?.replace(/\s*\n\s*\*\s*/gu, " ")]).toEqual([
          subpath,
          expect.stringMatching(NOT_SEMVER),
        ]);
      }
    },
  );
});
