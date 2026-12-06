import {
  roomPilot,
  type BlindIntroductionStage as Stage,
  type BlindRendezvous,
  type BrowserPeer,
} from "./environment";
import { roomBlindRendezvous } from "./services";
import { connectionAttempt } from "./connectionTimeline";
import { type BlindChatInvite } from "./blindChatInvite";
import { activateHosted } from "./hostedBlindChat";
import { discoveryProblem, IntroductionError } from "./connectionProblems";
import { roomCryptoEnabled } from "./cryptoPolicy";
import { DEFAULT_STUN_URLS, iceConfig } from "./defaults";
const introductionProgress: Record<Exclude<Stage, "authenticated">, string> = {
  discovery: "Looking for the other browser. Keep both tabs open…",
  identity: "Found the other browser. Checking the invitation…",
  exchange: "Invitation verified. Exchanging connection details…",
  route: "Opening the direct connection between your browsers…",
  certificate: "Direct connection open. Checking its certificate…",
  handshake: "Certificate verified. Setting up encryption…",
};
type Options = {
  invite: BlindChatInvite;
  /** The introduction module, when its loading began earlier (a room's
   * introduction starts it while the seat is reserved). */
  loading?: ReturnType<BlindRendezvous["load"]>;
  seat?: string;
  access?: Awaited<ReturnType<typeof activateHosted>>;
  lookup?: boolean;
  lookupUrls?: string[];
  afterActivation?: (
    stores: readonly string[],
    signal: AbortSignal,
  ) => Promise<string[]>;
  /** The room's R1 filter: applied to whatever list the connection uses. */
  filterLookup?: (urls: readonly string[]) => string[];
  signal: AbortSignal;
  onAdmission?: (end: number) => void;
  onProgress?: (message: string) => void;
  onIntroductionEnd?: (connected: boolean) => void;
};

/** Both blind chat and private groups use the same booking, encrypted discovery,
 * live certificate check, suite policy and cover-traffic deadline. */
export async function connectBlindPeer(options: Options): Promise<BrowserPeer> {
  const { invite, signal } = options;
  const report = connectionAttempt();
  const { module: sdk, wasm } = await (options.loading ??
    roomBlindRendezvous().load());
  signal.throwIfAborted();
  if (!roomCryptoEnabled(sdk.trialRoomPolicy, undefined, "Ed25519"))
    throw Error(
      "This release has retired an algorithm required by blind chat.",
    );
  if (typeof RTCPeerConnection !== "function")
    throw Error("This browser cannot open a WebRTC data channel.");
  const seat = options.seat ?? invite.guestPass;
  const access =
    options.access ?? (seat ? await activateHosted(seat, signal) : undefined);
  signal.throwIfAborted();
  if (access) report.record("store-checkin");
  const chosen =
    options.lookup === false
      ? []
      : access && options.afterActivation
        ? await options.afterActivation(access.contactedStores, signal)
        : (options.lookupUrls ?? [...DEFAULT_STUN_URLS]);
  const urls = options.filterLookup ? options.filterLookup(chosen) : chosen;
  signal.throwIfAborted();
  const rtc = iceConfig(urls);
  const remainingMs = access?.remainingMs ?? roomPilot().seconds * 1000;
  options.onAdmission?.(Date.now() + remainingMs);
  const deadline = new AbortController();
  let peer: BrowserPeer | undefined;
  let stage: Stage = "discovery";
  let scanned = 0;
  let missed = 0;
  let iceFailed = false;
  const timer = setTimeout(() => {
    if (peer) peer.finishIntroduction();
    else {
      const error =
        stage === "discovery"
          ? new IntroductionError(discoveryProblem(scanned, missed))
          : stage === "route"
            ? new IntroductionError("direct")
            : new Error(
                "The browsers found each other, but the secure connection did not finish in time.",
              );
      error.name = "BlindIntroductionExpiredError";
      deadline.abort(error);
    }
    options.onIntroductionEnd?.(!!peer);
  }, remainingMs);
  try {
    peer = await sdk.connectBrowserPeer({
      wasm,
      signal: AbortSignal.any([signal, deadline.signal]),
      capability: invite.secret.slice(),
      origins: invite.origins,
      windowMs: invite.windowMs,
      storeTickets: access?.tickets,
      discoveryTimeoutMs: remainingMs,
      rtcConfig: rtc,
      onMeasurement: ({ stage, detail }) => {
        if (signal.aborted) return;
        if (stage === "store-checkin") {
          scanned = detail.scannedWindows;
          missed = detail.missedWindows;
        }
        if (stage === "ice-failed") iceFailed = true;
        if (stage === "ice-connected") iceFailed = false;
        if (stage === "store-clock") report.record(stage, detail);
        else report.update(stage, detail);
      },
      onProgress: (next) => {
        stage = next;
        if (!signal.aborted && next === "identity") report.record("peer-found");
        if (!signal.aborted && next === "authenticated")
          report.record("session-ready");
        if (!signal.aborted && next !== "authenticated")
          options.onProgress?.(introductionProgress[next]);
      },
    });
    const connected = peer;
    return {
      ...connected,
      stop: () => {
        clearTimeout(timer);
        return connected.stop();
      },
    };
  } catch (error) {
    clearTimeout(timer);
    signal.throwIfAborted();
    if (iceFailed) throw new IntroductionError("direct", error);
    if (deadline.signal.aborted) throw deadline.signal.reason;
    throw error;
  }
}
