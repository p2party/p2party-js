// Type-check every package as an application sees it. Builds each package
// (`npm run dist` in every workspace), stages it as its release tarball lays
// it out (scripts/packageStage.mjs), packs it, installs every tarball into
// two small consumer projects (moduleResolution "bundler" and "nodenext")
// and runs tsc on each package's consumer:
//
// - consumer-<package>.ts imports a representative set of names from every
//   entry of the package and must type-check. Its `@ts-expect-error` lines
//   fail it if a type has become `any`.
// - wrong-<package>.ts holds one deliberate type error and must fail with it.
//
//   node scripts/checkConsumerTypes.mjs [package…]
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import {
  PACKAGES,
  packageRoot,
  projectRoot,
  readManifest,
  stagePackage,
} from "./packageStage.mjs";

const tsc = path.join(projectRoot, "node_modules/typescript-native7/bin/tsc");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

// The main entries by name: under NodeNext a default export reads as a
// CommonJS module's, because the packages are not "type": "module".
const consumers = {
  crypto: `import {
  generateMnemonic,
  libcrypto,
  newKeyPair,
  setWasmSourceUrl,
  sha512,
  validateMnemonicWords,
  type LibCrypto,
  type MnemonicValidation,
  type SignKeyPair,
} from "@p2party/crypto";

export const values = [
  generateMnemonic,
  libcrypto,
  newKeyPair,
  setWasmSourceUrl,
  validateMnemonicWords,
] as const;
export type Types = [LibCrypto, MnemonicValidation, SignKeyPair];
export const digest: Promise<Uint8Array> = sha512(new Uint8Array(1));

// Each line below must be an error. If a type became \`any\`, it is not,
// and tsc reports the unused directive.
// @ts-expect-error a key pair is not a number
export const notAPair: SignKeyPair = 42;
// @ts-expect-error a recovery phrase check is not a string
export const notAValidation: MnemonicValidation = "valid";
`,
  protocol: `import {
  DOOR_PROTOCOL_VERSION,
  PROTOCOL_VERSION,
  canonicalIp,
  readServerDescriptor,
  type Metadata,
  type MimeType,
  type ServerDescriptor,
} from "@p2party/protocol";

export const values = [
  DOOR_PROTOCOL_VERSION,
  PROTOCOL_VERSION,
  canonicalIp,
  readServerDescriptor,
] as const;
export type Types = [Metadata, MimeType, ServerDescriptor];

// @ts-expect-error a descriptor is not a string
export const notADescriptor: ServerDescriptor = "descriptor";
// @ts-expect-error the protocol version is a number
export const notAVersion: typeof PROTOCOL_VERSION = "4";
`,
  session: `import {
  createSession,
  generateSessionIdentity,
  restoreSession,
  type GeneratedSessionIdentity,
  type HandshakeTransport,
  type P2PartySession,
  type PqMode,
} from "@p2party/session";
import {
  createRecoverableIdentity,
  p2party,
  purgeIdentity,
  purgeStorage,
  type IdentityBackupStatus,
  type PurgeTargets,
} from "@p2party/session/identity";
import { readSigningIdentityId } from "@p2party/session/contact-verifier";

export const values = [
  createSession,
  generateSessionIdentity,
  restoreSession,
  createRecoverableIdentity,
  p2party.VERSION,
  purgeIdentity,
  purgeStorage,
  readSigningIdentityId,
] as const;
export type Types = [
  GeneratedSessionIdentity,
  HandshakeTransport,
  P2PartySession,
  PqMode,
  IdentityBackupStatus,
  PurgeTargets,
];
export const session: Awaited<ReturnType<typeof createSession>> extends P2PartySession
  ? true
  : false = true;

// @ts-expect-error a session is not a number
export const notASession: P2PartySession = 42;
// @ts-expect-error the post-quantum mode is one of a few names
export const notAMode: PqMode = "not-a-mode";
// @ts-expect-error a backup status is not a string
export const notAStatus: IdentityBackupStatus = "backed-up";
`,
  net: `import {
  loadDirectory,
  observeIceConnection,
  readRelayGrant,
  solveAdmissionWork,
  type IceObservation,
} from "@p2party/net";

export const values = [
  loadDirectory,
  observeIceConnection,
  readRelayGrant,
  solveAdmissionWork,
] as const;
export type Types = [IceObservation];

// @ts-expect-error an ICE observation is not a number
export const notAnObservation: IceObservation = 42;
`,
  rendezvous: `import {
  PrototypeStoreClient,
  runBlindRendezvousPrototype,
  type DeliveryProfileV1,
  type StoreDescriptorV1,
} from "@p2party/rendezvous";

export const values = [PrototypeStoreClient, runBlindRendezvousPrototype] as const;
export type Types = [DeliveryProfileV1, StoreDescriptorV1];

// @ts-expect-error a store descriptor is not a number
export const notADescriptor: StoreDescriptorV1 = 42;
`,
  rooms: `import {
  ControlLane,
  configureRoom,
  createDynamicGroup,
  createGroupEnvelopes,
  createOneRoomDoor,
  enterThroughDoor,
  joinByLink,
  purge,
  readRollingInvite,
  type DoorInstance,
  type DynamicGroup,
  type DynamicGroupState,
  type GroupEnvelopes,
} from "@p2party/rooms";
import { suggestRoomWords } from "@p2party/rooms/words";

export const values = [
  ControlLane,
  configureRoom,
  createDynamicGroup,
  createGroupEnvelopes,
  createOneRoomDoor,
  enterThroughDoor,
  joinByLink,
  purge,
  readRollingInvite,
  suggestRoomWords,
] as const;
export type Types = [DoorInstance, DynamicGroup, DynamicGroupState, GroupEnvelopes];
export const words: string[] = suggestRoomWords("ab");
export const purged: Promise<void> = purge();

// @ts-expect-error a room's state is not a number
export const notAState: DynamicGroupState = 42;
type LaneSession = Parameters<typeof ControlLane.create>[0];
// @ts-expect-error exportSecret is a method of the session
export const notALaneSession: LaneSession = { exportSecret: 42 };
`,
};

const wrongs = {
  crypto: `import type { SignKeyPair } from "@p2party/crypto";\nexport const notAPair: SignKeyPair = 42;\n`,
  protocol: `import type { ServerDescriptor } from "@p2party/protocol";\nexport const notADescriptor: ServerDescriptor = 42;\n`,
  session: `import type { P2PartySession } from "@p2party/session";\nexport const notASession: P2PartySession = 42;\n`,
  net: `import type { IceObservation } from "@p2party/net";\nexport const notAnObservation: IceObservation = 42;\n`,
  rendezvous: `import type { StoreDescriptorV1 } from "@p2party/rendezvous";\nexport const notADescriptor: StoreDescriptorV1 = 42;\n`,
  rooms: `import type { DynamicGroupState } from "@p2party/rooms";\nexport const notAState: DynamicGroupState = 42;\n`,
};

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

const selected = process.argv.slice(2);
for (const name of selected)
  if (!PACKAGES.includes(name)) throw new Error(`No package named ${name}`);
const checked = selected.length > 0 ? selected : PACKAGES;
for (const name of checked)
  if (!consumers[name]) throw new Error(`No consumer for @p2party/${name}`);

const work = mkdtempSync(path.join(tmpdir(), "p2party-consumer-types-"));
try {
  // Every package, as its release lays it out: a consumer of one package
  // installs the packages it uses too.
  const build = spawnSync(npm, ["run", "--silent", "dist", "--workspaces"], {
    cwd: projectRoot,
    env: { ...process.env, NODE_ENV: "production" },
    encoding: "utf8",
  });
  if (build.status !== 0)
    throw new Error(
      `The package builds failed\n${build.stdout}${build.stderr}`,
    );
  mkdirSync(path.join(work, "packed"));
  const tarballs = {};
  for (const name of PACKAGES) {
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
  for (const [resolution, options] of Object.entries(projects)) {
    const dir = path.join(work, resolution);
    for (const name of PACKAGES) {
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
    writeFileSync(path.join(dir, "package.json"), '{ "type": "module" }\n');
    const compilerOptions = {
      ...options,
      target: "es2022",
      strict: true,
      noEmit: true,
      skipLibCheck: true,
      lib: ["esnext", "dom", "dom.iterable"],
      types: [],
    };
    for (const name of checked) {
      const { version } = readManifest(name);
      const label = `${resolution}: @p2party/${name} ${version}`;
      writeFileSync(path.join(dir, `consumer-${name}.ts`), consumers[name]);
      writeFileSync(path.join(dir, `wrong-${name}.ts`), wrongs[name]);
      for (const file of [`consumer-${name}`, `wrong-${name}`])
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
    }
  }
  if (failed) process.exitCode = 1;
} finally {
  rmSync(work, { recursive: true, force: true });
}
