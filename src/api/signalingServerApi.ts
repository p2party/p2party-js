import {
  readSigningIdentityId,
  isSigningKeyPairHex,
  requireAllowedSigningSuite,
} from "../contactIdentity";
import { isSignalingVersionRefusal } from "../utils/protocolVersion";
import { debugLog } from "../utils/debug";
import { createApi } from "@reduxjs/toolkit/query";

import { setKeyPair } from "../reducers/keyPairSlice";
import { signalingServerActions } from "../reducers/signalingServerSlice";

import handleWebSocketMessage from "../handlers/handleWebSocketMessage";

import { uint8ArrayToHex, hexToUint8Array } from "../utils/uint8array";
import { isCanonicalEd25519Identity } from "../utils/identityRole";
import {
  signalingAttemptLifecycle,
  type SignalingAttempt,
} from "../utils/signalingAttemptLifecycle";
import { canonicalSignalingServerUrl } from "../utils/signalingServerBoundary";
import {
  sendAuthenticatedSignalingFrame,
  sendPeerConnectionRequest,
  type WebSocketBaseResult,
} from "../utils/signalingFrame";
import {
  answerImmediateSignalingHeartbeat,
  SignalingIngressQueue,
  SignalingSocketIngressLease,
} from "../utils/signalingIngressQueue";
import { MAX_SIGNALING_MESSAGE_CHARS } from "../utils/signalingBounds";
import {
  createSignalingHeartbeatWatchdog,
  type SignalingHeartbeatWatchdog,
  type SignalingHeartbeatWatchdogEnv,
  type SignalingWakeEventName,
} from "../utils/signalingHeartbeatWatchdog";
import { createSignalingReconnectController } from "../utils/signalingReconnectController";
import {
  SIGNALING_HEARTBEAT_CHECK_MS,
  SIGNALING_HEARTBEAT_TIMEOUT_MS,
  SIGNALING_PROTOCOL_VERSION,
  SIGNALING_RECONNECT_DELAYS_MS,
} from "../utils/constants";
import {
  acknowledgeRoomLeft,
  cancelRoomLeavesForSocket,
  parseRoomLeftAcknowledgement,
  RemoteRoomRevocationUnconfirmedError,
  requestRoomLeaveAcknowledgement,
  type RequestRoomLeaveOptions,
} from "../utils/roomLeaveCoordinator";
import { randomUuidV4 } from "../utils/correlationId";
import { createSignalingRelayIssuer } from "../utils/signalingRelayIssuer";
import { hasCurrentSocketProof } from "../utils/signalingAuth";
import {
  RelayRefusal,
  createAccountRelayIssuer,
  type RelayIssuer,
} from "../utils/relayIssuer";
import { loadDirectory } from "../directory";
import { signSignalingProof } from "../handlers/handleChallenge";

import { generateAccountSigningIdentity } from "../cryptography/contactSignature";
import { stopOutboxOwners } from "../handlers/outbox";
import { newX25519KeyPair } from "../cryptography/x25519";
import {
  crossSignIdentityX25519,
  verifyIdentityCrossSig,
} from "../cryptography/identityCrossSig";

import {
  getIdentityEd25519,
  getIdentityX25519,
  setIdentityDerivation,
  setIdentityEd25519,
  setIdentityX25519,
} from "../db/api";

import type { BaseQueryFn } from "@reduxjs/toolkit/query";
import type { State } from "../store";
import type {
  WebSocketMessageCandidateSend,
  WebSocketMessageDescriptionSend,
  WebSocketMessageRoomIdRequest,
  WebSocketMessagePeersRequest,
  WebSocketMessageConnectionResponse,
  WebSocketMessagePongResponse,
  WebSocketMessageLeaveRoomRequest,
  WebSocketPeerConnectionParams,
  // WebSocketSendMessageToPeerParams,
  WebSocketMessagePeerConnectionRequest,
} from "../utils/interfaces";
import type { BaseQueryApi } from "@reduxjs/toolkit/query";

export interface WebSocketParams {
  signalingServerUrl: string;
}

export interface WebSocketMessage {
  content:
    | WebSocketMessagePongResponse
    | WebSocketMessageCandidateSend
    | WebSocketMessageDescriptionSend
    | WebSocketMessageRoomIdRequest
    | WebSocketMessageLeaveRoomRequest
    | WebSocketMessagePeersRequest
    | WebSocketMessageConnectionResponse
    | WebSocketMessagePeerConnectionRequest;
}

let ws: WebSocket | null = null;
let wsIngressLease: SignalingSocketIngressLease | null = null;
export function currentSignalingRelayIssuer(
  getState: () => unknown,
): RelayIssuer {
  const { keyPair, signalingServer } = getState() as State;
  const socket = ws;
  const lease = captureSignalingSendLease();
  if (!socket || !lease || !hasCurrentSocketProof(keyPair, signalingServer))
    throw new Error("The signaling account is not signed in");
  const currentAccount = () => {
    const current = getState() as State;
    return (
      lease() &&
      hasCurrentSocketProof(current.keyPair, current.signalingServer) &&
      current.keyPair.challengeId === keyPair.challengeId &&
      current.keyPair.publicKey === keyPair.publicKey
    );
  };
  const signalingUrl = new URL(socket.url);
  if (signalingUrl.protocol === "wss:") {
    signalingUrl.protocol = "https:";
    return createAccountRelayIssuer({
      origin: signalingUrl.origin,
      account: keyPair.publicKey,
      current: currentAccount,
      sign: (bytes) => signSignalingProof(keyPair, bytes),
      directory: async (origin, signal) =>
        (await loadDirectory([origin], signal))[0],
    });
  }
  // The store's socket, described for the one relay exchange.
  const active = createSignalingRelayIssuer({
    channel: socket,
    host: signalingUrl.host.toLowerCase(),
    protocolVersion: SIGNALING_PROTOCOL_VERSION,
    peerId: keyPair.peerId,
    challengeId: keyPair.challengeId,
    send: (frame) => socket.send(frame),
    onClose(listener) {
      socket.addEventListener("close", listener, { once: true });
      return () => socket.removeEventListener("close", listener);
    },
    current: currentAccount,
    sign: (bytes) => signSignalingProof(keyPair, bytes),
  });
  return {
    requestRelay: active.requestRelay,
    returnRelay(grant, options) {
      if (ws === socket) return active.returnRelay(grant, options);
      if (!ws) throw new RelayRefusal("relay_busy");
      if (
        new URL(ws.url).origin !== new URL(socket.url).origin ||
        (getState() as State).keyPair.publicKey !== keyPair.publicKey
      )
        throw new Error("Relay issuing account or service changed");
      return currentSignalingRelayIssuer(getState).returnRelay(grant, options);
    },
  };
}
/** A pending offer can only be published through the socket that originated it. */
export const captureSignalingSendLease = (): (() => boolean) | undefined => {
  const socket = ws;
  const lease = wsIngressLease;
  if (!socket || !lease || socket.readyState !== WebSocket.OPEN)
    return undefined;
  return () =>
    socket === ws &&
    lease === wsIngressLease &&
    socket.readyState === WebSocket.OPEN &&
    lease.isCurrent(() => true);
};
// Liveness watchdog of the open socket in `ws`. Invariant: null, or owned by
// exactly that socket — every path that replaces `ws` stops it first.
let wsHeartbeatWatchdog: SignalingHeartbeatWatchdog | null = null;
const stopCurrentHeartbeatWatchdog = (): void => {
  wsHeartbeatWatchdog?.stop();
  wsHeartbeatWatchdog = null;
};

/**
 * The host the reconnect controller reads Redux state from and dispatches
 * through. Bound on every connect attempt; the tests rebind it directly. It is
 * NOT the store import, so this module keeps its existing dependency edges.
 */
type SignalingReconnectHost = {
  dispatch: (action: unknown) => unknown;
  getState: () => unknown;
};
let signalingReconnectHost: SignalingReconnectHost | null = null;

/**
 * Close codes after which reconnecting to the same URL with this build asks the
 * same refused question again. p2party-server 0.1.1 ends EVERY rejection it has
 * — failed verification, socket replacement, ping timeout, handler error — with
 * a bare `ws.close()`, which reaches the browser as `CloseEvent.code` 1000
 * (measured, 20/20 runs, against a real Bun WebSocket server on Bun 1.3.14 —
 * Bun's behaviour, not a protocol guarantee, so another runtime may still send
 * 1005 "no status received" for the same bare close()), so nothing the current
 * server sends is in this set; it exists so a policy gate in front of the
 * server (or a later server that says what it means) is not retried every 30 s
 * forever. 1002 is deliberately absent: a protocol error can be one mangled
 * frame from a proxy, which the next socket does not repeat.
 */
const PERMANENT_SIGNALING_CLOSE_CODES: ReadonlySet<number> = new Set([
  1003, // unsupported data — a build mismatch, identical on the next socket
  1008, // policy violation — the standard "your credentials are refused"
  1010, // mandatory extension missing — this build asks for it every time
]);

/**
 * Set by the close handler when the SERVER ended the socket with a code it
 * means as final. Cleared whenever a host is bound (a deliberate connect is
 * never blocked by an earlier refusal) and whenever a socket reaches `open`
 * (the endpoint is evidently not refusing this client).
 */
let signalingCloseIsPermanent = false;

export const setSignalingReconnectHost = (
  host: SignalingReconnectHost | null,
): void => {
  signalingReconnectHost = host;
  signalingCloseIsPermanent = false;
};

/**
 * Record how a socket ended, so the reconnect ladder can refuse a close the
 * server means as final. `selfInitiated` is what keeps the SDK's own protective
 * closes out of the policy: `onOverflow` closes with 1008 when this tab's
 * ingress backlog is exceeded, and local overload is exactly what bounded
 * backoff is for.
 */
export const noteSignalingSocketClose = (
  close: Readonly<{ code: number; selfInitiated: boolean }>,
): void => {
  signalingCloseIsPermanent =
    !close.selfInitiated && PERMANENT_SIGNALING_CLOSE_CODES.has(close.code);
  if (signalingCloseIsPermanent) stopOutboxOwners("terminal signaling refusal");
};

/** Positive-only spread applied to every ladder rung. */
const SIGNALING_RECONNECT_JITTER_FRACTION = 0.25;

/**
 * A ladder rung is a floor, never shortened, and at most 25 % longer. Without
 * this every client a server restart disconnected walks the identical
 * 1/2/4/8 s ladder and re-handshakes in lockstep, which is the same stampede
 * the restart caused. The spread lives here rather than in the controller
 * because the controller's ladder is exact by contract and its tests assert
 * exact delays; the scheduler this module injects is the seam that perturbs it.
 */
export const signalingReconnectDelayWithJitter = (delayMs: number): number => {
  const cryptoApi = globalThis.crypto;
  if (typeof cryptoApi?.getRandomValues !== "function") return delayMs;
  const word = cryptoApi.getRandomValues(new Uint32Array(1))[0];
  return (
    delayMs +
    Math.round(
      (delayMs * SIGNALING_RECONNECT_JITTER_FRACTION * word) / 0xffff_ffff,
    )
  );
};

/**
 * C4: a socket close that carries no browser wake event is otherwise terminal.
 * `settleClosedSocket` detects; this reconnects. Shared by the close handler,
 * the error handler and the heartbeat watchdog, so a peer whose socket died
 * while its edges stayed authenticated is found again within 1-30 s instead of
 * never.
 */
export const signalingReconnect = createSignalingReconnectController({
  delaysMs: SIGNALING_RECONNECT_DELAYS_MS,
  schedule: {
    setTimeout: (callback, delayMs) =>
      setTimeout(callback, signalingReconnectDelayWithJitter(delayMs)),
    clearTimeout: (handle) => {
      clearTimeout(handle);
    },
  },
  shouldReconnect: () => {
    const host = signalingReconnectHost;
    if (!host) return false;
    if (signalingCloseIsPermanent) return false;
    const { rooms, signalingServer } = host.getState() as State;
    if (
      signalingServer.refusal ||
      signalingServer.isConnected ||
      signalingServer.isEstablishingConnection
    )
      return false;
    if (signalingServer.serverUrl.length === 0) return false;
    return rooms.some((room) => room.signalingActive !== false);
  },
  reconnect: () => {
    const host = signalingReconnectHost;
    if (!host) return;
    const { signalingServer } = host.getState() as State;
    void host.dispatch(
      signalingServerApi.endpoints.connectWebSocket.initiate(
        signalingServer.serverUrl,
        { track: false },
      ),
    );
  },
});

/** Wake events the browser fires when a frozen/backgrounded page resumes. */
const browserWakeEnv = (): SignalingHeartbeatWatchdogEnv | undefined => {
  if (typeof window === "undefined" || typeof document === "undefined")
    return undefined;
  const targetOf = (name: SignalingWakeEventName): EventTarget =>
    name === "visibilitychange" ? document : window;
  return {
    addListener: (name, listener) =>
      targetOf(name).addEventListener(name, listener),
    removeListener: (name, listener) =>
      targetOf(name).removeEventListener(name, listener),
    isVisible: () => document.visibilityState === "visible",
  };
};

const websocketBaseQuery: BaseQueryFn<WebSocketParams, undefined> = async (
  { signalingServerUrl },
  api,
) => {
  let normalizedSignalingServerUrl: string;
  try {
    normalizedSignalingServerUrl =
      canonicalSignalingServerUrl(signalingServerUrl);
  } catch (error) {
    return {
      error: error instanceof Error ? error.message : "Invalid signaling URL",
    };
  }

  if (signalingAttemptLifecycle.isIdentityPurgeActive())
    return { error: "Identity purge is in progress" };

  const { keyPair, signalingServer } = api.getState() as State;
  if (
    signalingServer.refusal &&
    normalizedSignalingServerUrl === signalingServer.serverUrl
  )
    return { error: "Incompatible signaling protocol version" };
  if (
    ws ||
    signalingServer.isConnected ||
    (signalingServer.isEstablishingConnection &&
      signalingAttemptLifecycle.hasActiveAttempt())
  ) {
    if (
      canonicalSignalingServerUrl(signalingServer.serverUrl) !==
      normalizedSignalingServerUrl
    )
      return {
        error: "A different signaling server is already active",
      };
    debugLog("WebSocket already connected");

    return { data: undefined };
  }
  let lifecycleAttempt: SignalingAttempt;
  try {
    lifecycleAttempt = signalingAttemptLifecycle.begin(
      normalizedSignalingServerUrl,
    );
  } catch (error) {
    return {
      error:
        error instanceof Error
          ? error.message
          : "WebSocket connection attempt was rejected",
    };
  }
  api.dispatch(
    signalingServerActions.startConnecting(normalizedSignalingServerUrl),
  );
  // C4: the reconnect ladder reads room/socket state and re-dispatches connect
  // through this exact api handle, so it is rebound on every attempt.
  setSignalingReconnectHost(api);
  const { token: attempt, cancelled } = lifecycleAttempt;
  const attemptCancelled = cancelled.then((): WebSocketBaseResult => ({
    error: "WebSocket connection attempt was cancelled",
  }));

  const runAttempt = async (): Promise<WebSocketBaseResult> => {
    let socketForAttempt: WebSocket | null = null;
    let releaseIdentityBootstrap: (() => void) | null = null;
    const requireCurrentAttempt = (): void =>
      signalingAttemptLifecycle.assertCurrent(attempt);

    try {
      releaseIdentityBootstrap =
        await signalingAttemptLifecycle.acquireBootstrap(attempt);
      const toBuf = (u: Uint8Array): ArrayBuffer => {
        const b = new ArrayBuffer(u.byteLength);
        new Uint8Array(b).set(u);
        return b;
      };

      let publicKey = keyPair.publicKey;
      let secretKey = keyPair.secretKey;
      const storedEd = await getIdentityEd25519();
      requireCurrentAttempt();
      const storedEdPublicKey = storedEd
        ? uint8ArrayToHex(new Uint8Array(storedEd.pub))
        : "";
      const storedEdSecret = storedEd
        ? new Uint8Array(storedEd.secret)
        : undefined;
      const storedEdSecretKey = storedEdSecret
        ? uint8ArrayToHex(storedEdSecret)
        : "";
      storedEdSecret?.fill(0);

      const canonicalSecretKey = /^[0-9a-f]{128}$/;
      if (!isSigningKeyPairHex(publicKey, secretKey)) {
        if (storedEd) {
          publicKey = storedEdPublicKey;
          secretKey = storedEdSecretKey;
        } else {
          // One-way clean-v3 migration from the old plaintext localStorage row.
          const legacyPublic = localStorage.getItem("publicKey") ?? "";
          const legacySecret = localStorage.getItem("secretKey") ?? "";
          if (
            isCanonicalEd25519Identity(legacyPublic) &&
            canonicalSecretKey.test(legacySecret)
          ) {
            requireAllowedSigningSuite("Ed25519");
            publicKey = legacyPublic;
            secretKey = legacySecret;
            const secretBytes = hexToUint8Array(secretKey);
            try {
              await setIdentityEd25519({
                pub: toBuf(hexToUint8Array(publicKey)),
                secret: toBuf(secretBytes),
              });
            } finally {
              secretBytes.fill(0);
            }
            requireCurrentAttempt();
            // The adopted legacy key was generated from a random seed, so no
            // recovery phrase can ever reproduce it. Record that before the
            // user is ever offered a backup.
            await setIdentityDerivation("random");
            requireCurrentAttempt();
          } else {
            const generated = await generateAccountSigningIdentity();
            try {
              requireCurrentAttempt();
              publicKey = uint8ArrayToHex(generated.publicKey);
              secretKey = uint8ArrayToHex(generated.secretKey);
              await setIdentityEd25519({
                pub: toBuf(generated.publicKey),
                secret: toBuf(generated.secretKey),
              });
              requireCurrentAttempt();
              // Randomly seeded: unrecoverable by design. Persisting this is
              // what lets the app tell the user their identity cannot be
              // backed up, instead of silently offering an unusable phrase.
              await setIdentityDerivation("random");
              requireCurrentAttempt();
            } finally {
              generated.secretKey.fill(0);
            }
          }
        }
        api.dispatch(setKeyPair({ publicKey, secretKey }));
      } else if (
        !storedEd ||
        storedEdPublicKey !== publicKey ||
        storedEdSecretKey !== secretKey
      ) {
        const secretBytes = hexToUint8Array(secretKey);
        try {
          await setIdentityEd25519({
            pub: toBuf(hexToUint8Array(publicKey)),
            secret: toBuf(secretBytes),
          });
        } finally {
          secretBytes.fill(0);
        }
        requireCurrentAttempt();
      }
      const signingIdentity = readSigningIdentityId(publicKey);
      if (!signingIdentity) throw new Error("Invalid signing identity");
      requireAllowedSigningSuite(
        signingIdentity.credential?.suite ?? "Ed25519",
      );
      localStorage.removeItem("secretKey");

      // Ed identities certify the static DH key. PQ identities prove ownership
      // over the fresh hybrid handshake and reserve the certificate bytes as zero.
      const existing = await getIdentityX25519();
      requireCurrentAttempt();
      let valid = false;
      if (existing) {
        try {
          const certificate = new Uint8Array(existing.crossSig);
          valid = signingIdentity.credential
            ? certificate.length === 64 &&
              certificate.every((byte) => byte === 0)
            : await verifyIdentityCrossSig(
                new Uint8Array(existing.pub),
                certificate,
                hexToUint8Array(publicKey),
              );
        } finally {
          new Uint8Array(existing.secret).fill(0);
        }
      }
      requireCurrentAttempt();
      if (!valid) {
        const x = await newX25519KeyPair();
        const signingSecret = signingIdentity.credential
          ? undefined
          : hexToUint8Array(secretKey);
        try {
          requireCurrentAttempt();
          const crossSig = signingSecret
            ? await crossSignIdentityX25519(x.publicKey, signingSecret)
            : new Uint8Array(64);
          requireCurrentAttempt();
          await setIdentityX25519({
            pub: toBuf(x.publicKey),
            secret: toBuf(x.secretKey),
            crossSig: toBuf(crossSig),
          });
          requireCurrentAttempt();
        } finally {
          x.secretKey.fill(0);
          signingSecret?.fill(0);
        }
      }

      // Identity bootstrap may await IndexedDB and crypto. A manual disconnect
      // or replacement during those awaits owns the newer lifecycle.
      requireCurrentAttempt();
      releaseIdentityBootstrap();
      releaseIdentityBootstrap = null;
      socketForAttempt = new WebSocket(normalizedSignalingServerUrl);
      ws = socketForAttempt;
      socketForAttempt.binaryType = "arraybuffer";

      return await new Promise<WebSocketBaseResult>((resolve, reject) => {
        if (!socketForAttempt) {
          reject(new Error("WebSocket is null"));
          return;
        }
        const socket = socketForAttempt;
        const ownsSocketAttempt = (): boolean =>
          ws === socket && signalingAttemptLifecycle.isCurrent(attempt);
        const ingressLease = new SignalingSocketIngressLease();
        wsIngressLease = ingressLease;
        const isCurrentSocket = (): boolean =>
          wsIngressLease === ingressLease &&
          ingressLease.isCurrent(ownsSocketAttempt);
        const invalidateSocketIngress = (
          reason: "socket-closed" | "socket-replaced" | "ingress-rejected",
        ): void => {
          ingressLease.invalidate();
          cancelRoomLeavesForSocket(socket, reason);
          if (wsIngressLease === ingressLease) wsIngressLease = null;
        };
        const ingressQueue = new SignalingIngressQueue({
          onOverflow: () => {
            invalidateSocketIngress("ingress-rejected");
            if (!ownsSocketAttempt()) return;
            socket.onmessage = null;
            selfInitiatedClose = true;
            socket.close(1008, "signaling ingress backlog exceeded");
          },
          onTaskError: (error) => {
            console.error("Signaling ingress task failed", error);
          },
        });
        let settled = false;
        const resolveOnce = (
          result: { data: undefined } | { error: string },
        ) => {
          if (settled) return;
          settled = true;
          resolve(result);
        };
        const rejectOnce = (error: Error) => {
          if (settled) return;
          settled = true;
          reject(error);
        };
        const cancelAttempt = (): void => {
          resolveOnce({ error: "WebSocket connection attempt was cancelled" });
          if (ws !== socket) return;
          stopCurrentHeartbeatWatchdog();
          invalidateSocketIngress("socket-replaced");
          ingressQueue.close();
          socket.onmessage = null;
          socket.onopen = null;
          socket.onclose = null;
          socket.onerror = null;
          socket.close();
          ws = null;
        };
        if (isCurrentSocket())
          signalingAttemptLifecycle.addCancellationEffect(
            attempt,
            cancelAttempt,
          );
        // One settlement for every way this socket stops being ours after
        // open: the browser's close event, or the heartbeat watchdog deciding
        // the socket is half-open. The watchdog path must not wait for the
        // browser: a socket the platform silently dropped fires no close
        // event until TCP gives up, so the bookkeeping runs synchronously
        // here and the close handshake is merely started.
        let socketSettled = false;
        // True once THIS SDK closed the socket to protect the tab. Those closes
        // reuse standard codes (1008 in particular), so only a code the server
        // chose may be read as a permanent refusal.
        let selfInitiatedClose = false;
        let transportReportedError = false;
        const settleClosedSocket = (
          close?: Readonly<{ code: number; reason: string }>,
          refusal?: "version-mismatch",
        ): void => {
          if (socketSettled) return;
          socketSettled = true;
          stopCurrentHeartbeatWatchdog();
          invalidateSocketIngress("socket-closed");
          ingressQueue.close();
          socket.onmessage = null;
          socket.onopen = null;
          socket.onclose = null;
          socket.onerror = null;
          if (close) socket.close(close.code, close.reason);
          ws = null;
          signalingAttemptLifecycle.clear(attempt);

          api.dispatch(signalingServerActions.disconnect(refusal));
          // C4: every settle here is a close the SDK did not initiate —
          // websocketDisconnectQuery nulls onclose before closing, so a
          // deliberate disconnect never reaches this function. The heartbeat
          // watchdog's own close routes here too: it detects a dead socket, it
          // does not repair one.
          signalingReconnect.schedule("socket-closed");
          if (transportReportedError)
            rejectOnce(new Error("WebSocket connection failed"));
          else resolveOnce({ data: undefined });
        };
        // This socket's own instance: a beat that lands after the socket was
        // replaced hits a stopped watchdog (a no-op), never the successor's.
        let heartbeatWatchdog: SignalingHeartbeatWatchdog | null = null;
        let heartbeatSeen = false;
        const noteHeartbeat = (): void => {
          if (!heartbeatSeen) {
            // The server pings from its connection handler before any proof, so
            // the first heartbeat is the earliest honest evidence that THIS
            // socket is a fresh start rather than another failed attempt. Reset
            // the ladder here, not on `open`: a socket that opens and is closed
            // straight back must keep backing off.
            heartbeatSeen = true;
            signalingReconnect.succeeded();
          }
          heartbeatWatchdog?.beat();
        };
        try {
          socket.onopen = () => {
            if (!isCurrentSocket()) return;
            debugLog("WebSocket connected");
            const watchdog = createSignalingHeartbeatWatchdog({
              now: () => Date.now(),
              timeoutMs: SIGNALING_HEARTBEAT_TIMEOUT_MS,
              checkEveryMs: SIGNALING_HEARTBEAT_CHECK_MS,
              schedule: {
                setInterval: (callback, ms) => setInterval(callback, ms),
                clearInterval: (handle) => clearInterval(handle),
              },
              env: browserWakeEnv(),
              onDead: () => {
                if (!ownsSocketAttempt()) return;
                console.warn(
                  "p2party: no signaling heartbeat for " +
                    `${SIGNALING_HEARTBEAT_TIMEOUT_MS} ms; marking the socket disconnected`,
                );
                settleClosedSocket({
                  code: 4000,
                  reason: "signaling heartbeat lost",
                });
              },
            });
            heartbeatWatchdog = watchdog;
            wsHeartbeatWatchdog = watchdog;
            api.dispatch(signalingServerActions.connectionEstablished());
            // C4: a socket that reached `open` proves the endpoint is not
            // refusing this client, and makes every later unsolicited close
            // worth retrying. Re-armed on EVERY open, not only the first: a
            // refused fire leaves the controller armed with nothing pending.
            signalingCloseIsPermanent = false;
            signalingReconnect.arm();
            signalingAttemptLifecycle.disarmCancellation(attempt);
            resolveOnce({ data: undefined });
          };

          socket.onerror = (error) => {
            if (!ownsSocketAttempt()) return;
            console.error("WebSocket error:", error);
            // Browsers dispatch error before close. Only the CloseEvent carries
            // the server's refusal code. Its handler owns socket invalidation
            // and decides whether the reconnect ladder is permitted to run.
            transportReportedError = true;
          };

          socket.onmessage = (message) => {
            if (!isCurrentSocket()) return;
            const payloadSize =
              typeof message.data === "string"
                ? message.data.length
                : message.data instanceof ArrayBuffer
                  ? message.data.byteLength
                  : message.data instanceof Blob
                    ? message.data.size
                    : MAX_SIGNALING_MESSAGE_CHARS + 1;
            if (payloadSize > MAX_SIGNALING_MESSAGE_CHARS) {
              invalidateSocketIngress("ingress-rejected");
              ingressQueue.close();
              socket.onmessage = null;
              selfInitiatedClose = true;
              socket.close(1009, "signaling frame too large");
              return;
            }
            const roomLeft = parseRoomLeftAcknowledgement(message.data);
            if (roomLeft) {
              if (!acknowledgeRoomLeft(roomLeft, socket))
                console.error(
                  "Rejecting unsolicited or stale room leave acknowledgement",
                );
              return;
            }
            try {
              if (
                answerImmediateSignalingHeartbeat(message.data, {
                  raw: () => socket.send("PONG"),
                  json: () => {
                    const { keyPair } = api.getState() as State;
                    const result = sendAuthenticatedSignalingFrame(
                      socket,
                      {
                        content: {
                          type: "pong",
                          fromPeerId: keyPair.peerId,
                        },
                      },
                      api,
                      isCurrentSocket,
                    );
                    if ("error" in result) throw new Error(result.error);
                  },
                })
              ) {
                noteHeartbeat();
                return;
              }
            } catch (error) {
              console.error("Could not answer signaling heartbeat", error);
              invalidateSocketIngress("ingress-rejected");
              ingressQueue.close();
              socket.onmessage = null;
              selfInitiatedClose = true;
              socket.close(1011, "signaling heartbeat failed");
              return;
            }
            ingressQueue.enqueue(
              async () =>
                await handleWebSocketMessage(
                  message,
                  socket,
                  api,
                  isCurrentSocket,
                  noteHeartbeat,
                  () => {
                    if (!isCurrentSocket()) return;
                    stopOutboxOwners("terminal signaling refusal");
                    settleClosedSocket(
                      {
                        code: 4003,
                        reason: "Unsupported signaling protocol version",
                      },
                      "version-mismatch",
                    );
                  },
                ),
              payloadSize,
            );
          };

          socket.onclose = (event) => {
            if (!ownsSocketAttempt()) return;
            // Classify before settling: settleClosedSocket schedules the retry
            // and the ladder's predicate reads this.
            noteSignalingSocketClose({
              code: event.code,
              selfInitiated: selfInitiatedClose,
            });
            settleClosedSocket(
              undefined,
              !selfInitiatedClose &&
                isSignalingVersionRefusal(event.code, event.reason)
                ? "version-mismatch"
                : undefined,
            );
            debugLog("WebSocket disconnected");
          };
        } catch (error) {
          signalingAttemptLifecycle.disarmCancellation(attempt);
          rejectOnce(error instanceof Error ? error : new Error(String(error)));
        }

        // Cleanup function to close the WebSocket when the query is unsubscribed
        return () => {
          if (ownsSocketAttempt()) {
            debugLog("Cleaning up WebSocket connection...");
            signalingAttemptLifecycle.cancelActive();
            stopCurrentHeartbeatWatchdog();
            invalidateSocketIngress("socket-closed");
            ingressQueue.close();
            socket.onmessage = null;
            socket.onopen = null;
            socket.onclose = null;
            socket.onerror = null;
            socket.close();
            ws = null;
          }
        };
      });
    } catch (error) {
      releaseIdentityBootstrap?.();
      const ownsAttempt = signalingAttemptLifecycle.isCurrent(attempt);
      if (ownsAttempt && socketForAttempt && ws === socketForAttempt) {
        stopCurrentHeartbeatWatchdog();
        wsIngressLease?.invalidate();
        wsIngressLease = null;
        cancelRoomLeavesForSocket(socketForAttempt, "socket-closed");
        socketForAttempt.onmessage = null;
        socketForAttempt.onopen = null;
        socketForAttempt.onclose = null;
        socketForAttempt.onerror = null;
        socketForAttempt.close();
        ws = null;
      }

      if (ownsAttempt) {
        signalingAttemptLifecycle.clear(attempt);
        api.dispatch(signalingServerActions.disconnect());
        // C4: an attempt that died in the identity bootstrap never created a
        // socket, so no close or error event will ever arrive to carry the
        // ladder forward. Without this the ladder stalls armed-but-idle and
        // only an explicit connect() can revive it — the dead end this whole
        // fix exists to remove. A cancelled attempt does not own the lifecycle
        // and never reaches here, and a ladder that was never armed (no socket
        // has opened yet) still declines.
        signalingReconnect.schedule("socket-error");
      }
      if (
        !(error instanceof Error) ||
        error.message !== "WebSocket connection attempt was cancelled"
      )
        console.error("Error during WebSocket setup:", error);

      return { error: "WebSocket connection failed" };
    }
  };

  return await Promise.race([runAttempt(), attemptCancelled]);
};

const websocketDisconnectQuery: BaseQueryFn<undefined, undefined> = (
  _: undefined,
  api,
) => {
  // C4: the app is disconnecting on purpose. Disarm before anything can close,
  // so no ladder rung outlives the intent.
  signalingReconnect.cancel();
  const socket = ws;
  const ingressLease = wsIngressLease;
  ws = null;
  wsIngressLease = null;
  stopCurrentHeartbeatWatchdog();
  // Also cancels an attempt still awaiting identity bootstrap, where no
  // WebSocket object exists yet.
  signalingAttemptLifecycle.cancelActive();
  if (socket) {
    ingressLease?.invalidate();
    cancelRoomLeavesForSocket(socket, "socket-closed");
    socket.onmessage = null;
    socket.onopen = null;
    socket.onclose = null;
    socket.onerror = null;
    socket.close();

    debugLog("WebSocket manually disconnected");
  }

  api.dispatch(signalingServerActions.disconnect());

  return { data: undefined };
};

// BaseQuery for sending messages over WebSocket
const websocketSendMessageQuery: BaseQueryFn<WebSocketMessage, undefined> = (
  message,
  api,
) => {
  const socket = ws;
  const ingressLease = wsIngressLease;
  if (!socket || !ingressLease) return { error: "WebSocket is not open" };
  return sendAuthenticatedSignalingFrame(
    socket,
    message,
    api,
    () =>
      ws === socket &&
      wsIngressLease === ingressLease &&
      ingressLease.isCurrent(() => true),
  );
};

const websocketConnectWithPeerQuery: BaseQueryFn<
  WebSocketPeerConnectionParams,
  undefined
> = (params, api) => {
  const socket = ws;
  const ingressLease = wsIngressLease;
  if (!socket || !ingressLease) return { error: "WebSocket is not open" };
  return sendPeerConnectionRequest(socket, params, api, () =>
    Boolean(
      ws === socket &&
      wsIngressLease === ingressLease &&
      ingressLease.isCurrent(() => true),
    ),
  );
};

type CurrentSocketApi = Pick<BaseQueryApi, "dispatch" | "getState">;

/**
 * Send a correlated leave on the exact authenticated socket and wait for its
 * exact acknowledgement. The caller must make local room transport terminal
 * before invoking this network-only boundary.
 */
export const requestCurrentSocketRoomLeave = (
  api: CurrentSocketApi,
  roomUrl: string,
  options: RequestRoomLeaveOptions = {},
): Promise<void> => {
  const socket = ws;
  const ingressLease = wsIngressLease;
  const roomLeaveId = options.roomLeaveId ?? randomUuidV4();
  if (!socket || !ingressLease)
    return Promise.reject(
      new RemoteRoomRevocationUnconfirmedError(
        roomUrl,
        roomLeaveId,
        "no-current-socket",
      ),
    );
  const isCurrentSocket = (): boolean =>
    ws === socket &&
    wsIngressLease === ingressLease &&
    ingressLease.isCurrent(() => true);
  const { keyPair } = api.getState() as State;
  return requestRoomLeaveAcknowledgement(
    keyPair.peerId,
    roomUrl,
    socket,
    (request) => {
      const result = sendAuthenticatedSignalingFrame(
        socket,
        { content: request },
        api,
        isCurrentSocket,
      );
      if ("error" in result) throw new Error(result.error);
    },
    { ...options, roomLeaveId },
  );
};

// const websocketSendMessageToPeerQuery: BaseQueryFn<
//   WebSocketSendMessageToPeerParams,
//   void,
//   unknown
// > = async ({ data, toChannel }, api) => {
//   if (ws && ws.readyState === WebSocket.OPEN) {
//     const { keyPair } = api.getState() as State;
//
//     if (
//       isUUID(keyPair.peerId) &&
//       isHexadecimal(keyPair.challenge) &&
//       isHexadecimal(keyPair.signature) &&
//       // keyPair.signature.length === 1024 &&
//       keyPair.signature.length === 128 &&
//       keyPair.challenge.length === 64
//     ) {
//       const encryptionModule = await libcrypto({
//         wasmMemory: encryptionWasmMemory,
//       });
//
//       await handleSendMessageWebsocket(
//         data as string | File,
//         encryptionModule,
//         api,
//         toChannel,
//       );
//     }
//
//     return { data: undefined };
//   } else {
//     console.warn("WebSocket is not open");
//
//     return { data: undefined };
//   }
// };

const signalingServerApi = createApi({
  reducerPath: "signalingServerApi",
  baseQuery: websocketBaseQuery,
  endpoints: (builder) => ({
    connectWebSocket: builder.mutation<undefined, string>({
      query: (signalingServerUrl) => ({
        signalingServerUrl,
      }),
    }),
    disconnectWebSocket: builder.mutation<undefined, undefined>({
      queryFn: websocketDisconnectQuery,
    }),
    sendMessage: builder.mutation<undefined, WebSocketMessage>({
      queryFn: websocketSendMessageQuery,
    }),
    connectWithPeer: builder.mutation<undefined, WebSocketPeerConnectionParams>(
      {
        queryFn: websocketConnectWithPeerQuery,
      },
    ),
    // sendMessageToPeer: builder.mutation<void, WebSocketSendMessageToPeerParams>(
    //   {
    //     queryFn: websocketSendMessageToPeerQuery,
    //   },
    // ),
  }),
});

/** Queue one room request or reject immediately when RTK reports no send. */
export const sendRoomRequestMessage = async (
  api: Pick<BaseQueryApi, "dispatch">,
  request: WebSocketMessageRoomIdRequest,
): Promise<void> => {
  await api
    .dispatch(
      signalingServerApi.endpoints.sendMessage.initiate(
        {
          content: request,
        },
        { track: false },
      ),
    )
    .unwrap();
};

export default signalingServerApi;
