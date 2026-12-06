import { expect, test } from "bun:test";
import {
  createSignalingRelayIssuer,
  handleRelayReply,
} from "../../src/utils/signalingRelayIssuer";

const grant = {
  urls: ["turn:localhost:5348?transport=udp"],
  username: "1900000000:" + "b".repeat(22),
  credential: "a".repeat(86) + "==",
  expiresAtUnixSeconds: 1900000000,
};

test("the named issuer ties the signed grant to the proved socket, account and request", async () => {
  const frames: Record<string, string>[] = [];
  const socket = Object.assign(new EventTarget(), {
    url: "ws://localhost:5349/ws",
    send(text: string) {
      const frame = JSON.parse(text);
      frames.push(frame);
      const reply = {
        type: frame.type,
        protocolVersion: 8 as const,
        requestId: frame.requestId,
        result:
          frame.type === "relay-challenge"
            ? { challenge: "vector", difficulty: 1, expiresAt: 1 }
            : frame.type === "relay-return"
              ? { returned: true }
              : grant,
      };
      handleRelayReply({} as WebSocket, reply);
      queueMicrotask(() =>
        handleRelayReply(socket as unknown as WebSocket, reply),
      );
    },
  });
  const account = {
    publicKey: "key",
    peerId: "peer",
    challengeId: "verified-generation",
  };
  let signatureInput = "";
  let closing: (() => void) | undefined;
  const issuer = createSignalingRelayIssuer({
    channel: socket,
    host: new URL(socket.url).host,
    protocolVersion: 8,
    peerId: account.peerId,
    challengeId: account.challengeId,
    send: (frame) => socket.send(frame),
    onClose(listener) {
      closing = listener;
      return () => (closing = undefined);
    },
    current: () => true,
    sign: async (msg) => {
      signatureInput = new TextDecoder().decode(msg);
      return "signature";
    },
  });
  await issuer.returnRelay(await issuer.requestRelay());
  // Nothing stays subscribed to the socket once a request is answered.
  expect(closing).toBeUndefined();
  expect(frames.map((f) => f.type)).toEqual([
    "relay-challenge",
    "relay-grant",
    "relay-return",
  ]);
  const f = frames[1];
  expect(signatureInput.split("\0")).toEqual([
    "p2party/signaling/relay-grant/v1",
    "localhost:5349",
    "verified-generation",
    "peer",
    f.requestId,
    "vector",
    f.nonce,
  ]);
  expect(f.signature).toBe("signature");
  expect(frames[2].credential).toBe(grant.credential);
});
