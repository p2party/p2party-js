// The layer rule (scripts/layerRule.mjs, registered in eslint.config.mjs)
// that keeps each layer of src/ from importing a layer above it
// (docs/layers.md). Each case lints a few lines as if they were the named
// file; `npm run lint` fails on any of the refusals. The refusals include
// every way a review of the first version of the rule got past it.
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

describe("layer rule", () => {
  test.each([
    // Upward imports, each layer.
    ["src/crypto/x.ts", 'export * from "../protocol/wire";'],
    ["src/protocol/x.ts", 'export * from "../crypto/interfaces";'],
    ["src/session/db/x.ts", 'import "../../rooms/browserStorage";'],
    ["src/session/x.ts", 'export const f = () => import("../net/directory");'],
    [
      "src/session/x.ts",
      'export type T = typeof import("../rooms/sdk").createSession;',
    ],
    ["src/session/x.ts", 'export type { P } from "../rooms/sdk";'],
    ["src/net/x.ts", 'import "../rendezvous/windowRead";'],
    ["src/rendezvous/x.ts", 'import "../rooms/roomLookup";'],
    // The same upward import, spelled so that its text hides the layer.
    ["src/session/x.ts", 'import "./../rooms/sdk";'],
    ["src/session/x.ts", 'import "../crypto/../rooms/sdk";'],
    ["src/session/x.ts", 'import "../../src/rooms/sdk";'],
    ["src/session/db/x.ts", 'import "../../session/../rooms/sdk";'],
    ["src/session/x.ts", "export const f = () => import(`../rooms/sdk`);"],
    [
      "src/session/x.ts",
      'const where = "../rooms/sdk";\nexport const f = () => import(where);',
    ],
    // An import whose path is only known when the code runs.
    [
      "src/session/x.ts",
      "export const f = (layer: string) => import(`../${layer}/sdk`);",
    ],
    [
      "src/session/x.ts",
      'let where = "./wire";\nwhere = "../rooms/sdk";\nexport const f = () => import(where);',
    ],
    // Every extension a module of src/ may have.
    ["src/session/x.mts", 'import "../rooms/sdk";'],
    ["src/session/x.cts", 'import "../rooms/sdk";'],
    ["src/session/x.tsx", 'import "../rooms/sdk";'],
    ["src/session/x.js", 'import "../rooms/sdk";'],
    ["src/session/x.mjs", 'import "../rooms/sdk";'],
    ["src/session/x.cts", 'import sdk = require("../rooms/sdk");'],
    ["src/session/x.cts", 'export const sdk = require("../rooms/sdk");'],
    ["src/session/x.ts", '/// <reference path="../rooms/sdk.ts" />'],
    // Files and imports outside the known layers.
    ["src/x.ts", "export const x = 1;"],
    ["src/extra/x.ts", "export const x = 1;"],
    ["src/session/x.ts", 'import "../extra/y";'],
    ["src/session/x.ts", 'import "../top";'],
    ["src/entries/x.ts", 'import "../../server/store/storeCore";'],
    ["src/entries/x.ts", 'import "../../tests/support/fake";'],
    ["src/session/x.ts", 'import "p2party/room";'],
    // A path alias or an undeclared package, which the rule cannot place.
    ["src/rooms/x.ts", 'export { sha512 } from "@libcrypto";'],
    ["src/protocol/x.ts", 'import "@libcrypto/wasmLoader";'],
    ["src/session/x.ts", 'import "crypto";'],
    // A backslash, which TypeScript and rollup read as a separator.
    ["src/crypto/x.ts", 'export * from "..\\\\rooms\\\\sdk";'],
    ["src/rooms/x.ts", 'export * from "..\\\\session\\\\session";'],
    // A layer by its folder, which the package resolves to its bundle.
    ["src/entries/x.ts", 'export * from "../session";'],
    ["src/rooms/sdk.ts", 'export * from "../crypto";'],
    // Rooms reach the layers under them only through sdk.ts and indices.
    ["src/rooms/x.ts", 'import "../session/session";'],
    ["src/rooms/x.ts", 'import "../session/index";'],
    ["src/rooms/x.ts", 'export const f = () => import("../net/index");'],
    ["src/rooms/sdk.ts", 'export * from "../session/session";'],
    ["src/rooms/sdk.ts", 'export * from "../crypto/wasmLoader";'],
    ["src/rooms/sdk.ts", 'export * from "../session/db/index";'],
    ["src/rooms/sdk.ts", 'export * from "../rendezvous/index";'],
  ])("%s may not run %s", async (file, code) => {
    expect(await layerErrors(file, code)).toHaveLength(1);
  });

  test.each([
    ["src/crypto/x.ts", 'import "./interfaces";'],
    ["src/crypto/x.ts", 'import pkg from "../../package.json";'],
    ["src/session/db/x.ts", 'import { openDB } from "idb";'],
    ["src/session/db/x.ts", 'import type { DBSchema } from "idb/build/entry";'],
    ["src/crypto/x.ts", 'import { readFile } from "node:fs/promises";'],
    [
      "src/crypto/x.ts",
      'const fs = "node:fs/promises";\nexport const f = () => import(fs);',
    ],
    ["src/session/db/x.ts", 'import "../../crypto/interfaces";'],
    ["src/session/x.mts", 'import "../protocol/wire";'],
    ["src/net/x.ts", 'import "../session/session";'],
    ["src/rendezvous/x.ts", 'import "../net/directIce";'],
    ["src/rooms/x.ts", 'import "./sdk";'],
    ["src/rooms/x.ts", 'export const f = () => import("./sdk");'],
    ["src/rooms/x.ts", 'export type S = typeof import("./sdk");'],
    ["src/rooms/sdk.ts", 'export * from "../net/index";'],
    ["src/rooms/sdk.ts", 'export { sha512 } from "../crypto/index";'],
    ["src/entries/x.ts", 'export * from "../rooms/sdk";'],
    ["src/entries/x.ts", 'export * from "../session/index";'],
  ])("%s may run %s", async (file, code) => {
    expect(await layerErrors(file, code)).toEqual([]);
  });
});
