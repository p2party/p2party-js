// The lint rule of eslint.config.mjs that keeps each layer of src/ from
// importing a layer above it (docs/layers.md). Each case lints one line as if
// it were in the named file; `npm run lint` fails on any of the refusals.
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
  return result.messages
    .filter(({ ruleId }) =>
      ["no-restricted-imports", "no-restricted-syntax"].includes(ruleId ?? ""),
    )
    .map(({ message }) => message);
};

describe("layer rule", () => {
  test.each([
    ["src/crypto/x.ts", 'export * from "../protocol/wire";'],
    ["src/protocol/x.ts", 'export * from "../crypto/interfaces";'],
    ["src/session/db/x.ts", 'import "../../rooms/browserStorage";'],
    ["src/session/x.ts", 'export const f = () => import("../net/directory");'],
    [
      "src/session/x.ts",
      'export type T = typeof import("../rooms/sdk").createSession;',
    ],
    ["src/net/x.ts", 'import "../rendezvous/windowRead";'],
    ["src/rendezvous/x.ts", 'import "../rooms/roomLookup";'],
    ["src/rooms/x.ts", 'import "../session/session";'],
    ["src/rooms/x.ts", 'import "../crypto";'],
    ["src/rooms/sdk.ts", 'export * from "../rendezvous/client";'],
    ["src/entries/x.ts", 'import "../../server/store/storeCore";'],
  ])("%s may not run %s", async (file, code) => {
    expect(await layerErrors(file, code)).toHaveLength(1);
  });

  test.each([
    ["src/crypto/x.ts", 'import "./interfaces";'],
    ["src/session/db/x.ts", 'import "../../crypto/interfaces";'],
    ["src/net/x.ts", 'import "../session/session";'],
    ["src/rendezvous/x.ts", 'import "../net/directIce";'],
    ["src/rooms/x.ts", 'import "./sdk";'],
    ["src/rooms/sdk.ts", 'export * from "../net";'],
    ["src/entries/x.ts", 'export * from "../rooms/sdk";'],
  ])("%s may run %s", async (file, code) => {
    expect(await layerErrors(file, code)).toEqual([]);
  });
});
