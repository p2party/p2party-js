import { signSignalingProof } from "../handlers/handleChallenge";
import type { KeyPair } from "../reducers/keyPairSlice";
import { readAdmissionChallenge, solveAdmissionWork } from "./admissionWork";
import { randomUuidV4 } from "./correlationId";
import { SIGNALING_PROTOCOL_VERSION } from "./constants";
import {
  RelayRefusal,
  readRelayGrant,
  readRelayResult,
  readRelayReturn,
  type RelayIssuer,
} from "./relayIssuer";

type Frame = "relay-challenge" | "relay-grant" | "relay-return";
type RelayReply = {
  type: Frame;
  protocolVersion: 7;
  requestId: string;
  result: unknown;
};
const requests = new WeakMap<
  WebSocket,
  Map<string, (reply: RelayReply) => void>
>();

export function handleRelayReply(socket: WebSocket, reply: RelayReply): void {
  if (
    reply.protocolVersion !== SIGNALING_PROTOCOL_VERSION ||
    typeof reply.requestId !== "string"
  )
    return;
  requests.get(socket)?.get(reply.requestId)?.(reply);
}

export function createSignalingRelayIssuer(
  socket: WebSocket,
  account: KeyPair,
  current: () => boolean,
  sign = signSignalingProof,
): RelayIssuer {
  const host = new URL(socket.url).host.toLowerCase();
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
      requests.get(socket) ?? new Map<string, (reply: RelayReply) => void>();
    requests.set(socket, pending);
    return new Promise((resolve, reject) => {
      function stop() {
        clearTimeout(timer);
        pending.delete(requestId);
        signal?.removeEventListener("abort", abort);
        socket.removeEventListener("close", close);
      }
      function abort() {
        stop();
        reject(signal?.reason);
      }
      function close() {
        stop();
        reject(transportFailure("Relay signaling socket closed"));
      }
      const timer = setTimeout(() => {
        stop();
        reject(transportFailure("Relay signaling reply timed out"));
      }, 8_000);
      socket.addEventListener("close", close, { once: true });
      signal?.addEventListener("abort", abort, { once: true });
      pending.set(requestId, (reply) => {
        if (reply.type !== type) return;
        stop();
        if (current()) resolve(reply.result);
        else reject(transportFailure("Relay signaling socket changed"));
      });
      try {
        socket.send(
          JSON.stringify({
            type,
            requestId,
            fromPeerId: account.peerId,
            protocolVersion: SIGNALING_PROTOCOL_VERSION,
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
      const signature = await sign(
        account,
        new TextEncoder().encode(
          [
            "p2party/signaling/relay-grant/v1",
            host,
            account.challengeId,
            account.peerId,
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
