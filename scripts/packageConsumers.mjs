// What an application writes against each @p2party package, for the type
// checks of `npm run check:consumer` (scripts/checkConsumerTypes.mjs) and of
// `npm run release:pack` (scripts/buildRelease.mjs).
//
// - consumers[name] imports a representative set of names from every entry
//   of the package and must type-check. Its `@ts-expect-error` lines fail it
//   if a type has become `any`.
// - wrongs[name] holds one deliberate type error at line 2, column 14, and
//   must fail with it.
//
// Every entry is imported by its names: no entry has a default export, and
// checkConsumerTypes.mjs checks that a default import is refused.
export const consumers = {
  crypto: `import {
  VERSION,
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

export const version: string = VERSION;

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
  VERSION,
  DOOR_PROTOCOL_VERSION,
  PROTOCOL_VERSION,
  canonicalIp,
  readServerDescriptor,
  type Metadata,
  type MimeType,
  type ServerDescriptor,
} from "@p2party/protocol";

export const version: string = VERSION;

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
  VERSION,
  createSession,
  generateSessionIdentity,
  restoreSession,
  type GeneratedSessionIdentity,
  type HandshakeTransport,
  type P2PartySession,
  type PqMode,
} from "@p2party/session";

export const version: string = VERSION;
import {
  createRecoverableIdentity,
  p2party,
  purgeIdentity,
  type IdentityBackupStatus,
} from "@p2party/session/identity";
import { readSigningIdentityId } from "@p2party/session/contact-verifier";
// What @p2party/rooms imports from the session's internal entry.
import { purgeStorage, type PurgeTargets } from "@p2party/session/internal";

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
  VERSION,
  loadDirectory,
  observeIceConnection,
  readRelayGrant,
  solveAdmissionWork,
  type IceObservation,
} from "@p2party/net";

export const version: string = VERSION;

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
  VERSION,
  PrototypeStoreClient,
  runBlindRendezvousPrototype,
  type DeliveryProfileV1,
  type StoreDescriptorV1,
} from "@p2party/rendezvous";

export const version: string = VERSION;

export const values = [PrototypeStoreClient, runBlindRendezvousPrototype] as const;
export type Types = [DeliveryProfileV1, StoreDescriptorV1];

// @ts-expect-error a store descriptor is not a number
export const notADescriptor: StoreDescriptorV1 = 42;
`,
  rooms: `import {
  VERSION,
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

export const version: string = VERSION;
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
  transfers: `import { VERSION, upload, pickup, type Transport } from "@p2party/transfers";
import { readFragment, PIECE_BYTES, type Invitation } from "@p2party/transfers/wire";
import { privateTransport, type Route } from "@p2party/transfers/routing";
export const version: string = VERSION;
export const pieceBytes: number = PIECE_BYTES;
export const read: (fragment: string) => Invitation = readFragment;
export const connect: (routes: Route[]) => Transport = privateTransport;
export const actions = [upload, pickup] as const;
// @ts-expect-error a transport takes a Request
export const invalidTransport: Transport = (value: string) => Promise.resolve(new Response(value));
`,
  wallet: `import { VERSION } from "@p2party/wallet";
import {
  WalletError,
  readSuiteRules,
  unpackArchive,
  type SuiteRules,
  type WalletData,
} from "@p2party/wallet/format";
import {
  canonicalSnapshot,
  snapshotFingerprint,
  type Snapshot,
} from "@p2party/wallet/snapshot";
import {
  prepareNewWallet,
  restoreWallet,
  type OpenedWallet,
} from "@p2party/wallet/core";
import {
  generateNativeReceive,
  importSigner,
  type WalletSigner,
} from "@p2party/wallet/keys";
import { catchUpSession, type CatchUpSession } from "@p2party/wallet/catch-up";
import {
  reconcileReceives,
  type ReceiveStatus,
} from "@p2party/wallet/reconcile";
import {
  createReplay,
  verifyPublicHistory,
  type Checkpoint,
  type HistoryEvidence,
} from "@p2party/wallet/public-ledger";
import {
  composeTransfer,
  parsePaymentRequest,
  requestQrDataUrl,
  type PaymentRequest,
  type TransferRequest,
} from "@p2party/wallet/receive";
import { prepareKit, type PendingBackup } from "@p2party/wallet/receive-kit";

export const version: string = VERSION;
const rules: SuiteRules = { retiredReceives: [], retiredSignatures: [3, 4] };

export async function openAndExtend(
  archive: string,
  code: string,
): Promise<string> {
  const wallet: OpenedWallet = await restoreWallet(archive, code, rules);
  const pending: PendingBackup = await wallet.prepareReceive(1);
  const name: string = pending.filename;
  pending.cancel();
  wallet.lock();
  return name;
}

export const values = [
  readSuiteRules,
  unpackArchive,
  canonicalSnapshot,
  snapshotFingerprint,
  prepareNewWallet,
  importSigner,
  generateNativeReceive,
  catchUpSession,
  reconcileReceives,
  createReplay,
  verifyPublicHistory,
  parsePaymentRequest,
  requestQrDataUrl,
  composeTransfer,
  prepareKit,
] as const;
export type Types = [
  WalletData,
  Snapshot,
  WalletSigner,
  CatchUpSession,
  ReceiveStatus,
  Checkpoint,
  HistoryEvidence,
  PaymentRequest,
  TransferRequest,
];
export const failure: Error = new WalletError("words for a person");

// @ts-expect-error the retired suites are lists of suite ids
export const notRules: SuiteRules = { retiredReceives: "1", retiredSignatures: [] };
// @ts-expect-error a signer's public key is bytes
export const notAKey: WalletSigner["publicKey"] = "0x00";
// @ts-expect-error a receive request's state is one of four
export const notAState: ReceiveStatus["state"] = "pending";
// @ts-expect-error a wallet's revision is a number
export const notARevision: OpenedWallet["revision"] = "1";
`,
};

export const wrongs = {
  crypto: `import type { SignKeyPair } from "@p2party/crypto";\nexport const notAPair: SignKeyPair = 42;\n`,
  protocol: `import type { ServerDescriptor } from "@p2party/protocol";\nexport const notADescriptor: ServerDescriptor = 42;\n`,
  session: `import type { P2PartySession } from "@p2party/session";\nexport const notASession: P2PartySession = 42;\n`,
  net: `import type { IceObservation } from "@p2party/net";\nexport const notAnObservation: IceObservation = 42;\n`,
  rendezvous: `import type { StoreDescriptorV1 } from "@p2party/rendezvous";\nexport const notADescriptor: StoreDescriptorV1 = 42;\n`,
  rooms: `import type { DynamicGroupState } from "@p2party/rooms";\nexport const notAState: DynamicGroupState = 42;\n`,
  transfers: `import type { Invitation } from "@p2party/transfers/wire";\nexport const notAnInvite: Invitation = 42;\n`,
  wallet: `import type { Snapshot } from "@p2party/wallet/snapshot";\nexport const notASnapshot: Snapshot = 42;\n`,
};

/**
 * The names each entry must export, by the subpath an application imports:
 * `npm run release:pack` imports every entry of the installed package and
 * checks it exports these. Every JavaScript entry is listed, and every main
 * entry exports its package's VERSION (tests/packageVersions.test.ts).
 */
export const publicNames = {
  crypto: {
    ".": ["VERSION", "libcrypto", "setWasmSourceUrl", "sha512", "newKeyPair"],
  },
  protocol: {
    ".": ["VERSION", "readServerDescriptor", "canonicalIp", "PROTOCOL_VERSION"],
  },
  session: {
    ".": [
      "VERSION",
      "createSession",
      "restoreSession",
      "generateSessionIdentity",
      "createConfirmedFileSender",
      "openConfirmedFileReceiver",
      "SessionReplayError",
    ],
    "./identity": [
      "createRecoverableIdentity",
      "getIdentityBackupStatus",
      "purgeIdentity",
    ],
    "./contact-verifier": ["readSigningIdentityId"],
    "./internal": ["purgeStorage"],
  },
  net: {
    ".": [
      "VERSION",
      "loadDirectory",
      "readRelayGrant",
      "solveAdmissionWork",
      "pickForRoom",
    ],
  },
  rendezvous: {
    ".": ["VERSION", "PrototypeStoreClient", "runBlindRendezvousPrototype"],
  },
  rooms: {
    ".": [
      "VERSION",
      "configureRoom",
      "createDynamicGroup",
      "rollingInviteLink",
      "readRollingInvite",
      "enterGroup",
      "enterThroughDoor",
      "joinByLink",
      "listenForGuest",
      "createVolunteerRelay",
      "GroupReload",
      "connectionAttempt",
      "createGroupEnvelopes",
      "purge",
    ],
    "./words": ["suggestRoomWords"],
  },
  transfers: {
    ".": ["VERSION", "upload", "pickup", "cachePieces", "swarmIntroductions"],
    "./wire": ["readFragment", "fragment", "PIECE_BYTES"],
    "./routing": ["privateTransport", "idleCover", "mintTicket"],
  },
  wallet: {
    ".": ["VERSION"],
    "./format": ["WalletError", "packArchive", "unpackArchive"],
    "./snapshot": ["snapshotFingerprint", "canonicalSnapshot"],
    "./core": ["prepareNewWallet", "restoreWallet"],
    "./keys": ["importSigner", "generateNativeReceive"],
    "./catch-up": ["catchUpSession"],
    "./reconcile": ["reconcileReceives"],
    "./public-ledger": ["verifyPublicHistory", "createReplay"],
    "./receive": ["parsePaymentRequest", "requestQrDataUrl"],
    "./receive-kit": ["prepareKit"],
  },
};
