/**
 * Relay grants over a logged-in signaling socket: `relay-challenge`,
 * `relay-grant` and `relay-return`, each answered by a frame of the same type
 * that carries the request's id. One implementation for every socket that
 * speaks them: the store's signaling socket and a room's door socket
 * (room/doorSignaling.ts) describe themselves as a {@link RelaySignaling}.
 */
import { readAdmissionChallenge, solveAdmissionWork } from "./admissionWork";
import { randomUuidV4 } from "./correlationId";
import {
  RelayRefusal,
  readRelayGrant,
  readRelayResult,
  readRelayReturn,
  type RelayIssuer,
} from "./relayIssuer";

type Frame = "relay-challenge" | "relay-grant" | "relay-return";
export type RelayReply = {
  type: Frame;
  protocolVersion: number;
  requestId: string;
  result: unknown;
};
/** A logged-in signaling socket, as the relay exchange uses it. */
export type RelaySignaling = {
  /** What replies are routed by: the socket object itself. */
  channel: object;
  /** The authority the login bound: the socket URL's host, lowercase. */
  host: string;
  protocolVersion: number;
  peerId: string;
  /** The login generation the server named. */
  challengeId: string;
  send(frame: string): void;
  /** Call `listener` when the socket closes; the result removes it. */
  onClose(listener: () => void): () => void;
  /** This socket and login are still the ones a grant is asked on. */
  current(): boolean;
  /** Sign with the key this socket logged in with, as hex. */
  sign(message: Uint8Array<ArrayBuffer>): Promise<string>;
};
const requests = new WeakMap<
  object,
  Map<string, (reply: RelayReply) => void>
>();

/** A relay reply that arrived on the socket `channel`. */
export function handleRelayReply(channel: object, reply: RelayReply): void {
  if (typeof reply.requestId !== "string") return;
  requests.get(channel)?.get(reply.requestId)?.(reply);
}

/** How long a relay request waits for its reply. */
const REPLY_MS = 8_000;

export function createSignalingRelayIssuer(
  signaling: RelaySignaling,
): RelayIssuer {
  const { channel, current } = signaling;
  function exchange(
    type: Frame,
    requestId: string,
    fields: object,
    signal?: AbortSignal,
  ): Promise<unknown> {
    signal?.throwIfAborted();
    const transportFailure = (message: string) =>
      type === "relay-return"
        ? new RelayRefusal("relay_busy")
        : new Error(message);
    if (!current()) throw transportFailure("Relay signaling socket changed");
    const pending =
      requests.get(channel) ?? new Map<string, (reply: RelayReply) => void>();
    requests.set(channel, pending);
    return new Promise((resolve, reject) => {
      function stop() {
        clearTimeout(timer);
        pending.delete(requestId);
        signal?.removeEventListener("abort", abort);
        unsubscribe();
      }
      function abort() {
        stop();
        reject(signal?.reason);
      }
      const timer = setTimeout(() => {
        stop();
        reject(transportFailure("Relay signaling reply timed out"));
      }, REPLY_MS);
      const unsubscribe = signaling.onClose(() => {
        stop();
        reject(transportFailure("Relay signaling socket closed"));
      });
      signal?.addEventListener("abort", abort, { once: true });
      pending.set(requestId, (reply) => {
        if (
          reply.type !== type ||
          reply.protocolVersion !== signaling.protocolVersion
        )
          return;
        stop();
        if (current()) resolve(reply.result);
        else reject(transportFailure("Relay signaling socket changed"));
      });
      try {
        signaling.send(
          JSON.stringify({
            type,
            requestId,
            fromPeerId: signaling.peerId,
            protocolVersion: signaling.protocolVersion,
            ...fields,
          }),
        );
      } catch (error) {
        stop();
        reject(error);
      }
    });
  }
  return {
    async requestRelay({ signal } = {}) {
      const challenge = readAdmissionChallenge(
        readRelayResult(
          await exchange("relay-challenge", randomUuidV4(), {}, signal),
        ),
      );
      const work = await solveAdmissionWork(challenge, { signal });
      const requestId = randomUuidV4();
      if (!current()) throw new Error("Relay signaling socket changed");
      const signature = await signaling.sign(
        new TextEncoder().encode(
          [
            "p2party/signaling/relay-grant/v1",
            signaling.host,
            signaling.challengeId,
            signaling.peerId,
            requestId,
            work.challenge,
            work.nonce,
          ].join("\0"),
        ),
      );
      return readRelayGrant(
        await exchange(
          "relay-grant",
          requestId,
          { ...work, signature },
          signal,
        ),
      );
    },
    async returnRelay({ username, credential }, { signal } = {}) {
      readRelayReturn(
        await exchange(
          "relay-return",
          randomUuidV4(),
          { username, credential },
          signal,
        ),
      );
    },
  };
}
