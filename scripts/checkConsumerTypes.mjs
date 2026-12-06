// Type-check the package as an application sees it. Builds lib/ into a
// temporary folder, packs it with this package.json's `files`, installs the
// tarball into two small consumer projects (moduleResolution "bundler" and
// "nodenext") and runs tsc on each:
//
// - consumer.ts imports a representative set of names from every entry and
//   must type-check. Its `@ts-expect-error` lines fail it if a type has
//   become `any`.
// - wrong.ts holds one deliberate type error and must fail with it.
//
//   node scripts/checkConsumerTypes.mjs
import { execFileSync, spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tsc = path.join(root, "node_modules/typescript-native7/bin/tsc");
const rollup = path.join(root, "node_modules/.bin/rollup");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

// The main entry by name: under NodeNext its default export reads as a
// CommonJS module's, because the package is not "type": "module".
const consumer = `import {
  createRecoverableIdentity,
  p2party,
  type IdentityBackupStatus,
} from "p2party";
import {
  DOOR_PROTOCOL_VERSION,
  createSession,
  generateSessionIdentity,
  loadDirectory,
  readServerDescriptor,
  restoreSession,
  type GeneratedSessionIdentity,
  type HandshakeTransport,
  type P2PartySession,
  type PqMode,
  type ServerDescriptor,
} from "p2party/session";
import {
  ControlLane,
  configureRoom,
  createDynamicGroup,
  createGroupEnvelopes,
  createOneRoomDoor,
  enterThroughDoor,
  joinByLink,
  readRollingInvite,
  type DoorInstance,
  type DynamicGroup,
  type DynamicGroupState,
  type GroupEnvelopes,
} from "p2party/room";
import { suggestRoomWords } from "p2party/room-words";
import { readSigningIdentityId } from "p2party/contact-verifier";

export const values = [
  p2party.VERSION,
  createRecoverableIdentity,
  DOOR_PROTOCOL_VERSION,
  createSession,
  generateSessionIdentity,
  loadDirectory,
  readServerDescriptor,
  restoreSession,
  ControlLane,
  configureRoom,
  createDynamicGroup,
  createGroupEnvelopes,
  createOneRoomDoor,
  enterThroughDoor,
  joinByLink,
  readRollingInvite,
  suggestRoomWords,
  readSigningIdentityId,
] as const;
export type Types = [
  IdentityBackupStatus,
  GeneratedSessionIdentity,
  HandshakeTransport,
  P2PartySession,
  PqMode,
  ServerDescriptor,
  DoorInstance,
  DynamicGroup,
  DynamicGroupState,
  GroupEnvelopes,
];
export const session: Awaited<ReturnType<typeof createSession>> extends P2PartySession
  ? true
  : false = true;
export const words: string[] = suggestRoomWords("ab");

// Each line below must be an error. If a type became \`any\`, it is not,
// and tsc reports the unused directive.
// @ts-expect-error a session is not a number
export const notASession: P2PartySession = 42;
// @ts-expect-error a room's state is not a number
export const notAState: DynamicGroupState = 42;
// @ts-expect-error the post-quantum mode is one of a few names
export const notAMode: PqMode = "not-a-mode";
// @ts-expect-error a descriptor is not a string
export const notADescriptor: ServerDescriptor = "descriptor";
type LaneSession = Parameters<typeof ControlLane.create>[0];
// @ts-expect-error exportSecret is a method of the session
export const notALaneSession: LaneSession = { exportSecret: 42 };
`;

const wrong = `import type { P2PartySession } from "p2party/session";
export const notASession: P2PartySession = 42;
`;

const projects = {
  bundler: { module: "esnext", moduleResolution: "bundler" },
  nodenext: { module: "nodenext", moduleResolution: "nodenext" },
};

const run = (command, args, options = {}) =>
  execFileSync(command, args, { stdio: "inherit", ...options });

const typecheck = (dir, file) =>
  spawnSync(process.execPath, [tsc, "-p", path.join(dir, file)], {
    encoding: "utf8",
  });

const work = mkdtempSync(path.join(tmpdir(), "p2party-consumer-types-"));
try {
  // The package as `release:pack` lays it out: package.json and lib/.
  const pkg = path.join(work, "package");
  const lib = path.join(pkg, "lib");
  mkdirSync(lib, { recursive: true });
  copyFileSync(path.join(root, "package.json"), path.join(pkg, "package.json"));
  const env = {
    ...process.env,
    NODE_ENV: "production",
    P2PARTY_ANALYZE: "false",
    P2PARTY_OUTPUT_DIR: lib,
  };
  for (const config of ["rollup.worker.config.ts", "rollup.config.ts"])
    run(
      rollup,
      ["--config", config, "--configPlugin", "typescript", "--silent"],
      {
        cwd: root,
        env,
      },
    );
  for (const file of ["libcrypto.wasm", "libcrypto.provenance.json"])
    copyFileSync(path.join(root, "src/crypto", file), path.join(lib, file));
  run(
    npm,
    ["pack", "--ignore-scripts", "--silent", "--pack-destination", work],
    {
      cwd: pkg,
      stdio: ["ignore", "ignore", "inherit"],
    },
  );
  const tarball = readdirSync(work).find((name) => name.endsWith(".tgz"));
  if (!tarball) throw new Error("npm pack wrote no tarball");

  let failed = false;
  for (const [name, options] of Object.entries(projects)) {
    const dir = path.join(work, name);
    const installed = path.join(dir, "node_modules", "p2party");
    mkdirSync(installed, { recursive: true });
    run("tar", [
      "-xzf",
      path.join(work, tarball),
      "-C",
      installed,
      "--strip-components",
      "1",
    ]);
    writeFileSync(path.join(dir, "package.json"), '{ "type": "module" }\n');
    writeFileSync(path.join(dir, "consumer.ts"), consumer);
    writeFileSync(path.join(dir, "wrong.ts"), wrong);
    const compilerOptions = {
      ...options,
      target: "es2022",
      strict: true,
      noEmit: true,
      skipLibCheck: true,
      lib: ["esnext", "dom", "dom.iterable"],
      types: [],
    };
    for (const file of ["consumer", "wrong"])
      writeFileSync(
        path.join(dir, `tsconfig.${file}.json`),
        JSON.stringify({ compilerOptions, files: [`${file}.ts`] }),
      );

    const good = typecheck(dir, "tsconfig.consumer.json");
    if (good.status !== 0) {
      failed = true;
      console.error(
        `${name}: the consumer does not type-check\n${good.stdout}${good.stderr}`,
      );
    } else console.log(`${name}: the consumer type-checks`);

    const bad = typecheck(dir, "tsconfig.wrong.json");
    const expected = /wrong\.ts\(2,14\): error TS2322/u;
    if (bad.status === 0 || !expected.test(bad.stdout)) {
      failed = true;
      console.error(
        `${name}: the deliberate error was not reported\n${bad.stdout}${bad.stderr}`,
      );
    } else console.log(`${name}: the deliberate error is reported`);
  }
  if (failed) process.exitCode = 1;
} finally {
  rmSync(work, { recursive: true, force: true });
}
