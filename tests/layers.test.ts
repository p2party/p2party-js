// The package rule (scripts/layerRule.mjs, registered in eslint.config.mjs)
// that keeps each package of packages/ from importing a package above it, or
// reaching into another by a path (docs/layers.md). Each case lints a few
// lines as if they were the named file; `npm run lint` fails on any of the
// refusals. The refusals include every way a review of the rule's earlier
// versions got past it.
import { describe, expect, test } from "bun:test";
import { ESLint } from "eslint";
import { join } from "node:path";

const ROOT = join(import.meta.dir, "..");
const eslint = new ESLint({
  cwd: ROOT,
  overrideConfigFile: join(ROOT, "eslint.config.mjs"),
});

const layerErrors = async (file: string, code: string) => {
  const [result] = await eslint.lintText(code + "\n", {
    filePath: join(ROOT, file),
  });
  const fatal = result.messages.filter(({ fatal }) => fatal);
  if (fatal.length > 0) throw new Error(fatal[0].message);
  return result.messages
    .filter(({ ruleId }) => ruleId === "p2party/layers")
    .map(({ message }) => message);
};

describe("package rule", () => {
  test.each([
    // Upward imports, each package.
    ["packages/crypto/src/x.ts", 'export * from "@p2party/protocol";'],
    ["packages/protocol/src/x.ts", 'export * from "@p2party/crypto";'],
    ["packages/session/src/db/x.ts", 'import "@p2party/rooms";'],
    [
      "packages/session/src/x.ts",
      'export const f = () => import("@p2party/net");',
    ],
    [
      "packages/session/src/x.ts",
      'export type T = typeof import("@p2party/rooms").purge;',
    ],
    ["packages/session/src/x.ts", 'export type { P } from "@p2party/rooms";'],
    ["packages/net/src/x.ts", 'import "@p2party/rendezvous";'],
    ["packages/rendezvous/src/x.ts", 'import "@p2party/rooms";'],
    ["packages/rooms/src/x.ts", 'import "@p2party/rendezvous";'],
    ["packages/wallet/src/x.ts", 'import "@p2party/crypto";'],
    // The same import, spelled as a path into the package's folder.
    ["packages/session/src/x.ts", 'import "../../rooms/src/purge";'],
    ["packages/session/src/x.ts", 'import "./../../rooms/src/purge";'],
    ["packages/session/src/db/x.ts", 'import "../../../crypto/src/index";'],
    ["packages/rooms/src/x.ts", 'import "../../session/src/session";'],
    [
      "packages/session/src/x.ts",
      "export const f = () => import(`../../rooms/src/purge`);",
    ],
    [
      "packages/session/src/x.ts",
      'const where = "@p2party/rooms";\nexport const f = () => import(where);',
    ],
    // An import whose path is only known when the code runs.
    [
      "packages/session/src/x.ts",
      "export const f = (name: string) => import(`@p2party/${name}`);",
    ],
    [
      "packages/session/src/x.ts",
      'let where = "./wire";\nwhere = "@p2party/rooms";\nexport const f = () => import(where);',
    ],
    // Every extension a module of a package may have.
    ["packages/session/src/x.mts", 'import "@p2party/rooms";'],
    ["packages/session/src/x.cts", 'import "@p2party/rooms";'],
    ["packages/session/src/x.tsx", 'import "@p2party/rooms";'],
    ["packages/session/src/x.js", 'import "@p2party/rooms";'],
    ["packages/session/src/x.mjs", 'import "@p2party/rooms";'],
    ["packages/session/src/x.cts", 'import sdk = require("@p2party/rooms");'],
    [
      "packages/session/src/x.cts",
      'export const sdk = require("@p2party/rooms");',
    ],
    [
      "packages/session/src/x.ts",
      '/// <reference path="../../rooms/src/index.ts" />',
    ],
    // An entry another package does not export, or one not declared.
    ["packages/rooms/src/x.ts", 'import "@p2party/session/src/db/api";'],
    ["packages/rooms/src/x.ts", 'import "@p2party/session/db.worker";'],
    ["packages/rooms/src/x.ts", 'import "@p2party/crypto/wasmLoader";'],
    ["packages/session/src/x.ts", 'import "@p2party/net";'],
    // Itself by name, a package that does not exist, the old package.
    ["packages/session/src/x.ts", 'import "@p2party/session";'],
    ["packages/rooms/src/x.ts", 'import "@p2party/rooms/words";'],
    ["packages/rooms/src/x.ts", 'import "@p2party/ledger";'],
    ["packages/wallet/src/x.mjs", 'import "@p2party/crypto";'],
    ["packages/session/src/x.ts", 'import "p2party/room";'],
    // Files and imports outside the known packages.
    ["packages/extra/src/x.ts", "export const x = 1;"],
    ["packages/session/src/x.ts", 'import "../top";'],
    ["packages/rooms/src/x.ts", 'import "../../../server/store/storeCore";'],
    ["packages/rooms/src/x.ts", 'import "../tests/support/doorRoom";'],
    ["packages/session/src/x.ts", 'import "../../../package.json";'],
    // A path alias or an undeclared package, which the rule cannot place.
    ["packages/rooms/src/x.ts", 'export { sha512 } from "@libcrypto";'],
    ["packages/protocol/src/x.ts", 'import "@libcrypto/wasmLoader";'],
    ["packages/session/src/x.ts", 'import "crypto";'],
    ["packages/crypto/src/x.ts", 'import { openDB } from "idb";'],
    // A backslash, which TypeScript and rollup read as a separator.
    ["packages/crypto/src/x.ts", 'export * from "..\\\\rooms\\\\sdk";'],
    ["packages/rooms/src/x.ts", 'export * from ".\\\\sdk";'],
    // A folder, which a build resolves differently from a file.
    ["packages/session/src/x.ts", 'export * from "./db";'],
    ["packages/session/src/db/x.ts", 'export * from "..";'],
  ])("%s may not run %s", async (file, code) => {
    expect(await layerErrors(file, code)).toHaveLength(1);
  });

  test.each([
    ["packages/crypto/src/x.ts", 'import "./interfaces";'],
    ["packages/crypto/src/x.ts", 'import { version } from "../package.json";'],
    ["packages/session/src/db/x.ts", 'import { openDB } from "idb";'],
    [
      "packages/session/src/db/x.ts",
      'import type { DBSchema } from "idb/build/entry";',
    ],
    [
      "packages/crypto/src/x.ts",
      'import { readFile } from "node:fs/promises";',
    ],
    [
      "packages/crypto/src/x.ts",
      'const fs = "node:fs/promises";\nexport const f = () => import(fs);',
    ],
    ["packages/session/src/db/x.ts", 'import "./api";'],
    ["packages/session/src/x.mts", 'import "@p2party/protocol";'],
    ["packages/rendezvous/src/x.ts", 'import "@p2party/net";'],
    // An @p2party package released from another repository, declared.
    [
      "packages/wallet/src/x.mjs",
      'import { readHandle } from "@p2party/ledger-client";',
    ],
    ["packages/wallet/src/x.mjs", 'import "@p2party/ledger-client/crypto";'],
    [
      "packages/rooms/src/x.ts",
      'import { purgeStorage } from "@p2party/session/identity";',
    ],
    [
      "packages/rooms/src/x.ts",
      'import words from "@p2party/crypto/wordlist.json" with { type: "json" };',
    ],
    [
      "packages/rooms/src/x.ts",
      'export const f = () => import("@p2party/net");',
    ],
    [
      "packages/rooms/src/x.ts",
      'export type S = typeof import("@p2party/session");',
    ],
  ])("%s may run %s", async (file, code) => {
    expect(await layerErrors(file, code)).toEqual([]);
  });
});
