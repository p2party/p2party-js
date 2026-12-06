import type {
  ContactSignatureProvider,
  IdentitySigningSuite,
} from "@p2party/session";
import type { IceObservation } from "@p2party/net";

/**
 * What a peer-hosted room needs from the application that runs it.
 *
 * The room protocol lives in the SDK; where its cryptography module comes
 * from, which signing algorithms a release still accepts, which hosted
 * introduction service it books, and the native post-quantum signer are the
 * application's. Call {@link configureRoom} once at startup, before a room
 * transport, invitation or introduction is used. Every value is read when it
 * is needed, never when a module loads, so the order of imports does not
 * matter.
 */
export interface RoomEnvironment {
  /** The `libcrypto.wasm` bytes, integrity-checked by the application. */
  readonly loadWasmBinary?: () => Promise<ArrayBuffer>;
  /** The native ML-DSA and SLH-DSA signer for post-quantum contact keys. */
  readonly contactSignatureProvider?: () => Promise<ContactSignatureProvider>;
  /** The algorithms this release accepts. Defaults to every SDK suite. */
  readonly cryptoPolicy?: RoomCryptoPolicy;
  /** The signing algorithm of a fresh member identity, when not given. */
  readonly signingPreference?: () => Promise<IdentitySigningSuite>;
  /** The origin every invitation link names. Defaults to p2party.com. */
  readonly publicOrigin?: string;
  /** The hosted introduction service's published terms. */
  readonly pilot?: RendezvousPilot;
  /** The pinned blind-discovery module used by store introductions. */
  readonly blindRendezvous?: BlindRendezvous;
}

/** A reviewed release's algorithms, by family. */
export interface RoomCryptoPolicy {
  readonly identity: readonly string[];
  readonly keyAgreement: readonly string[];
  readonly pinAuthentication: readonly string[];
  readonly hybridSuites: readonly string[];
}

/** The hosted introduction service: its stores, cadence and price. */
export interface RendezvousPilot {
  readonly operator: string;
  readonly stores: readonly string[];
  readonly chainId: string;
  readonly genesisFileSha256: string;
  readonly windowMs: number;
  readonly seconds: number;
  readonly startWithinSeconds: number;
  readonly price: number;
}

/** A blind-discovery module and its delivery profiles. */
export interface BlindRendezvous {
  readonly profiles: {
    readonly compact: {
      readonly scanBytesPerStore: number;
      readonly windows: readonly number[];
    };
  };
  /** The pinned module and the WASM bytes it was built against, fetched
   * together and integrity-checked by the application. */
  readonly load: () => Promise<{
    module: BlindRendezvousModule;
    wasm: ArrayBuffer;
  }>;
}

export interface BrowserPeer {
  finishIntroduction(): void;
  send(bytes: Uint8Array): Promise<void>;
  receive(timeoutMs: number): Promise<Uint8Array>;
  stop(): Promise<unknown> | undefined;
}

export type BlindIntroductionStage =
  | "discovery"
  | "identity"
  | "exchange"
  | "route"
  | "certificate"
  | "handshake"
  | "authenticated";

export interface BlindRendezvousModule {
  readonly trialRoomPolicy: Readonly<{
    wireVersion: number;
    authMode: string;
    pqMode: string;
  }>;
  connectBrowserPeer(options: {
    wasm: ArrayBuffer;
    capability: Uint8Array;
    origins: readonly [string, string];
    storeTickets?: readonly [string, string];
    discoveryTimeoutMs?: number;
    windowMs: number;
    rtcConfig: RTCConfiguration;
    signal: AbortSignal;
    onMeasurement?: (
      event:
        | IceObservation
        | { stage: "store-clock"; detail: { offsetMs: number; rttMs: number } }
        | {
            stage: "store-checkin";
            detail: {
              scannedWindows: number;
              missedWindows: number;
              bytesDownloaded: number;
            };
          },
    ) => void;
    onProgress: (stage: BlindIntroductionStage) => void;
  }): Promise<BrowserPeer>;
}

let environment: RoomEnvironment = {};
const listeners: (() => void)[] = [];

/** Set or replace parts of the room's environment. Later calls merge. */
export function configureRoom(next: RoomEnvironment): void {
  environment = { ...environment, ...next };
  for (const listener of listeners) listener();
}

/** Run now and after every {@link configureRoom}: for settings a module
 * hands on to another layer, such as the crypto policy's signing suites. */
export function onRoomConfigured(listener: () => void): void {
  listeners.push(listener);
  listener();
}

/** The configured environment. The accessors live in services.ts, apart from
 * what invitation links need, so a page that only reads a link stays small. */
export const roomEnvironment = (): RoomEnvironment => environment;

export const roomSetting = <K extends keyof RoomEnvironment>(
  key: K,
): NonNullable<RoomEnvironment[K]> =>
  environment[key] ??
  ((): never => {
    throw new Error(`@p2party/rooms needs configureRoom({ ${key} }) first.`);
  })();

export const roomPublicOrigin = (): string =>
  environment.publicOrigin ?? "https://p2party.com";

export const roomPilot = (): RendezvousPilot => roomSetting("pilot");
