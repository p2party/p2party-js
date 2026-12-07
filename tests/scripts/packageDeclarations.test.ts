import { afterEach, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  RESOLUTIONS,
  commonJsDeclarations,
  preparePackageDeclarations,
  validatePackageDeclarations,
  writeModuleDeclarations,
} from "../../scripts/packageDeclarations.mjs";

const projectRoot = fileURLToPath(new URL("../../", import.meta.url));
const fixtures: string[] = [];
const createFixture = (manifest: Record<string, unknown> = {}) => {
  const root = mkdtempSync(path.join(tmpdir(), "p2party-declarations-"));
  fixtures.push(root);
  const packageRoot = path.join(root, "package");
  const put = (relative: string, source: string) => {
    const target = path.join(packageRoot, relative);
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, source);
  };
  put(
    "package.json",
    JSON.stringify({
      name: "p2party",
      types: "lib/index.d.mts",
      exports: {
        ".": { types: "./lib/index.d.mts", default: "./lib/index.mjs" },
        "./session": {
          types: "./lib/session.d.mts",
          default: "./lib/session.mjs",
        },
        "./room": { types: "./lib/room.d.mts", import: "./lib/room.mjs" },
      },
      ...manifest,
    }),
  );
  put("lib/session.d.mts", "export interface Session { id: string }");
  put(
    "lib/room.d.mts",
    "export interface RoomEnvironment { readonly publicOrigin?: string }",
  );
  return { root, packageRoot, put };
};

/** An application of the fixture package: every entry, and one deliberate
 * error that must stay an error. */
const consumer = `
import p2party from "p2party";
import * as session from "p2party/session";
import * as room from "p2party/room";
const status: Promise<{ publicKey: string }> = p2party.getIdentityBackupStatus();
const environment: room.RoomEnvironment = { publicOrigin: "https://example.org" };
void [p2party, session, room, environment, status];
// @ts-expect-error The public API must retain real types, not any.
void p2party.restoreIdentityFromMnemonic(42);
`;

const files = (root: string) =>
  readdirSync(root, { recursive: true })
    .map(String)
    .map((file) => file.split(path.sep).join("/"))
    .sort();

afterEach(() => {
  for (const fixture of fixtures.splice(0))
    rmSync(fixture, { recursive: true, force: true });
});

describe("ES module declarations", () => {
  test("each .d.ts becomes an .d.mts whose relative imports name .mjs files", () => {
    const fixture = createFixture();
    const lib = path.join(fixture.packageRoot, "lib");
    fixture.put(
      "lib/index.d.ts",
      `/// <reference path="./ambient.d.ts" />
import type { Input } from "./input";
export { Output } from "./output.js";
export * from "./nested";
export type Lazy = import("./lazy").Lazy;
export type Data = typeof import("./nested/data").data;
export type { Session } from "./session.mjs";
export type { ServerDescriptor } from "@p2party/protocol";
export type Result = Input & Ambient;
//# sourceMappingURL=index.d.ts.map
`,
    );
    fixture.put(
      "lib/index.d.ts.map",
      JSON.stringify({ version: 3, file: "index.d.ts", mappings: "" }),
    );
    fixture.put("lib/input.d.ts", "export interface Input { input: number }");
    fixture.put(
      "lib/output.d.ts",
      'export interface Output { output: import("./input").Input }',
    );
    fixture.put("lib/nested/index.d.ts", 'export * from "../lazy";');
    fixture.put("lib/nested/data.d.ts", "export declare const data: 1;");
    fixture.put("lib/lazy.d.ts", "export interface Lazy { lazy: true }");
    fixture.put("lib/ambient.d.ts", "interface Ambient { ambient: true }");
    fixture.put("lib/index.mjs", "export {};");
    writeModuleDeclarations(lib);
    expect(files(lib)).toEqual([
      "ambient.d.mts",
      "index.d.mts",
      "index.d.mts.map",
      "index.mjs",
      "input.d.mts",
      "lazy.d.mts",
      "nested",
      "nested/data.d.mts",
      "nested/index.d.mts",
      "output.d.mts",
      "room.d.mts",
      "session.d.mts",
    ]);
    expect(readFileSync(path.join(lib, "index.d.mts"), "utf8"))
      .toBe(`/// <reference path="./ambient.d.mts" />
import type { Input } from "./input.mjs";
export { Output } from "./output.mjs";
export * from "./nested/index.mjs";
export type Lazy = import("./lazy.mjs").Lazy;
export type Data = typeof import("./nested/data.mjs").data;
export type { Session } from "./session.mjs";
export type { ServerDescriptor } from "@p2party/protocol";
export type Result = Input & Ambient;
//# sourceMappingURL=index.d.mts.map
`);
    expect(
      JSON.parse(readFileSync(path.join(lib, "index.d.mts.map"), "utf8")),
    ).toEqual({ version: 3, file: "index.d.mts", mappings: "" });
    expect(readFileSync(path.join(lib, "output.d.mts"), "utf8")).toBe(
      'export interface Output { output: import("./input.mjs").Input }',
    );
    expect(readFileSync(path.join(lib, "nested/index.d.mts"), "utf8")).toBe(
      'export * from "../lazy.mjs";',
    );
    expect(commonJsDeclarations(fixture.packageRoot)).toEqual([]);
  });

  test("a relative import that reaches no declaration stops the build", () => {
    const fixture = createFixture();
    fixture.put(
      "lib/index.d.ts",
      'export type Missing = import("./missing").Missing;',
    );
    expect(() =>
      writeModuleDeclarations(path.join(fixture.packageRoot, "lib")),
    ).toThrow("index.d.ts imports ./missing, which is no declaration");
  });

  test("a package without type module ships no declaration TypeScript reads as CommonJS", () => {
    const fixture = createFixture();
    fixture.put("lib/index.d.ts", "export {};");
    fixture.put("lib/legacy.d.cts", "export {};");
    expect(commonJsDeclarations(fixture.packageRoot)).toEqual([
      "lib/index.d.ts",
      "lib/legacy.d.cts",
    ]);
    const module = createFixture({ type: "module" });
    module.put("lib/index.d.ts", "export {};");
    module.put("lib/legacy.d.cts", "export {};");
    expect(commonJsDeclarations(module.packageRoot)).toEqual([
      "lib/legacy.d.cts",
    ]);
  });
});

describe("public declaration packaging", () => {
  test("retains all reference forms, extension substitution and cycles while pruning private declarations", () => {
    const fixture = createFixture();
    fixture.put(
      "lib/index.d.mts",
      `
/// <reference path="./ambient.d.mts" />
import type { Input } from "./input.mjs";
import type * as Legacy from "./legacy/index.mjs";
export { Output } from "./output.mjs";
export type Lazy = import("./lazy.mjs").Lazy;
export type Result = Input & Legacy.Legacy & Ambient;
`,
    );
    fixture.put(
      "lib/input.d.mts",
      'export interface Input { input: number; cycle?: import("./output.mjs").Output }',
    );
    fixture.put(
      "lib/output.d.mts",
      'export interface Output { output: import("./input.mjs").Input }',
    );
    fixture.put(
      "lib/legacy/index.d.mts",
      "export interface Legacy { legacy: true }",
    );
    fixture.put("lib/lazy.d.mts", "export interface Lazy { lazy: true }");
    fixture.put("lib/ambient.d.mts", "interface Ambient { ambient: true }");
    fixture.put(
      "lib/internal/research.d.mts",
      "export interface Unreachable { private: true }",
    );
    fixture.put("lib/index.mjs", "export {};");
    const result = preparePackageDeclarations(fixture);
    expect(result.retained).toEqual([
      "lib/ambient.d.mts",
      "lib/index.d.mts",
      "lib/input.d.mts",
      "lib/lazy.d.mts",
      "lib/legacy/index.d.mts",
      "lib/output.d.mts",
      "lib/room.d.mts",
      "lib/session.d.mts",
    ]);
    expect(result.removed).toBe(1);
    expect(
      existsSync(path.join(fixture.packageRoot, "lib/internal/research.d.mts")),
    ).toBe(false);
    expect(
      readFileSync(path.join(fixture.packageRoot, "lib/index.mjs"), "utf8"),
    ).toBe("export {};");
  });

  test("fails closed on a missing public dependency before pruning anything", () => {
    const fixture = createFixture();
    fixture.put(
      "lib/index.d.mts",
      'export type Missing = import("./missing.mjs").Missing;',
    );
    fixture.put("lib/private.d.mts", "export {};");
    expect(() => preparePackageDeclarations(fixture)).toThrow(
      "Unresolved or unpackaged declaration import",
    );
    expect(
      existsSync(path.join(fixture.packageRoot, "lib/private.d.mts")),
    ).toBe(true);
  });

  test("refuses a public declaration TypeScript reads as CommonJS before pruning anything", () => {
    const fixture = createFixture();
    fixture.put("lib/index.d.mts", 'export * from "./inner.js";');
    fixture.put("lib/inner.d.ts", "export interface Inner { inner: true }");
    fixture.put("lib/private.d.mts", "export {};");
    expect(() => preparePackageDeclarations(fixture)).toThrow(
      "TypeScript reads lib/inner.d.ts as CommonJS",
    );
    expect(
      existsSync(path.join(fixture.packageRoot, "lib/private.d.mts")),
    ).toBe(true);
  });

  test("rejects declaration references outside the package lib tree", () => {
    const fixture = createFixture();
    fixture.put(
      "lib/index.d.mts",
      '/// <reference path="../private.d.mts" />\nexport {};',
    );
    fixture.put("private.d.mts", "interface Private {}");
    expect(() => preparePackageDeclarations(fixture)).toThrow(
      "escapes the packaged lib tree",
    );
  });

  test("makes the real LibCrypto declarations ES modules and checks them under every resolution, without dev types or ambient conflicts", () => {
    const fixture = createFixture();
    for (const name of ["libcrypto.d.ts", "emscripten.d.ts"])
      fixture.put(
        `lib/cryptography/${name}`,
        readFileSync(
          path.join(projectRoot, "packages/crypto/src", name),
          "utf8",
        ),
      );
    fixture.put(
      "lib/index.d.ts",
      `
import type { LibCrypto } from "./cryptography/libcrypto";
export declare function getIdentityBackupStatus(crypto?: LibCrypto): Promise<{ publicKey: string }>;
export declare function restoreIdentityFromMnemonic(mnemonic: string): Promise<{ publicKey: string }>;
declare const p2party: { getIdentityBackupStatus: typeof getIdentityBackupStatus; restoreIdentityFromMnemonic: typeof restoreIdentityFromMnemonic };
export default p2party;
`,
    );
    writeModuleDeclarations(path.join(fixture.packageRoot, "lib"));
    const result = preparePackageDeclarations(fixture);
    expect(result.retained).toContain("lib/cryptography/libcrypto.d.mts");
    expect(result.retained).toContain("lib/cryptography/emscripten.d.mts");
    expect(Object.keys(RESOLUTIONS)).toEqual([
      "bundler",
      "preserve",
      "node16",
      "node18",
      "node18-nodenext",
      "node20",
      "nodenext",
    ]);
    expect(() =>
      validatePackageDeclarations({
        packageRoot: fixture.packageRoot,
        packageName: "p2party",
        consumer,
        projectRoot,
        consumerRoot: path.join(fixture.root, "consumer"),
      }),
    ).not.toThrow();
  }, 60_000);

  test("strict validation rejects an unresolved declaration even when skipLibCheck in the SDK is true", () => {
    const fixture = createFixture();
    fixture.put(
      "lib/index.d.mts",
      'export declare function getIdentityBackupStatus(crypto?: import("./missing.mjs").Crypto): Promise<{ publicKey: string }>; export declare function restoreIdentityFromMnemonic(mnemonic: string): Promise<{ publicKey: string }>; declare const p2party: { getIdentityBackupStatus: typeof getIdentityBackupStatus; restoreIdentityFromMnemonic: typeof restoreIdentityFromMnemonic }; export default p2party;',
    );
    expect(() =>
      validatePackageDeclarations({
        packageRoot: fixture.packageRoot,
        packageName: "p2party",
        consumer,
        projectRoot,
        consumerRoot: path.join(fixture.root, "consumer"),
      }),
    ).toThrow("Cannot find module './missing.mjs'");
  });

  test("strict validation refuses a tarball that holds a declaration TypeScript reads as CommonJS", () => {
    const fixture = createFixture();
    fixture.put("lib/index.d.mts", "export {};");
    fixture.put("lib/stray.d.ts", "export {};");
    expect(() =>
      validatePackageDeclarations({
        packageRoot: fixture.packageRoot,
        packageName: "p2party",
        consumer,
        projectRoot,
        consumerRoot: path.join(fixture.root, "consumer"),
      }),
    ).toThrow("TypeScript reads lib/stray.d.ts as CommonJS");
  });

  test("strict validation type-checks under Node16 resolution too", () => {
    // In a package marked "type": "module" a .d.ts is an ES module, so the
    // format check passes it; its extensionless relative import, which
    // bundler resolution accepts, is refused by Node16 resolution, as Node
    // refuses it.
    const fixture = createFixture({
      type: "module",
      types: "lib/index.d.ts",
      exports: {
        ".": { types: "./lib/index.d.ts", default: "./lib/index.mjs" },
        "./session": {
          types: "./lib/session.d.mts",
          default: "./lib/session.mjs",
        },
        "./room": { types: "./lib/room.d.mts", import: "./lib/room.mjs" },
      },
    });
    fixture.put(
      "lib/index.d.ts",
      'export type { Inner } from "./inner";\nexport declare function getIdentityBackupStatus(): Promise<{ publicKey: string }>; export declare function restoreIdentityFromMnemonic(mnemonic: string): Promise<{ publicKey: string }>; declare const p2party: { getIdentityBackupStatus: typeof getIdentityBackupStatus; restoreIdentityFromMnemonic: typeof restoreIdentityFromMnemonic }; export default p2party;',
    );
    fixture.put("lib/inner.d.ts", "export interface Inner { inner: true }");
    expect(() =>
      validatePackageDeclarations({
        packageRoot: fixture.packageRoot,
        packageName: "p2party",
        consumer,
        projectRoot,
        consumerRoot: path.join(fixture.root, "consumer"),
      }),
    ).toThrow(/^Under node16 resolution:[\s\S]*TS2834/u);
  }, 60_000);
});
