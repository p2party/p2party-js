import { describe, expect, test } from "bun:test";
import {
  DirectFirstRelay,
  RELAY_CONTROL_CHANNEL,
  MAX_HOSTED_RELAY_FILE_BYTES,
} from "../../src/api/webrtc/pathUpgrade";
import {
  createSignalingRelayIssuer,
  handleRelayReply,
} from "../../src/utils/signalingRelayIssuer";
import type { KeyPair } from "../../src/reducers/keyPairSlice";

const grant = {
  urls: ["turn:localhost:5348?transport=udp"],
  username: "1900000000:" + "b".repeat(22),
  credential: "a".repeat(86) + "==",
  expiresAtUnixSeconds: 1900000000,
};
const direct = { iceServers: [{ urls: ["stun:localhost:5348"] }] };
const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
class Channel extends EventTarget {
  label = RELAY_CONTROL_CHANNEL;
  readyState = "open";
  sent: string[] = [];
  answerChecks = true;
  close() {
    this.readyState = "closed";
  }
  send(value: string) {
    this.sent.push(value);
    const { checkRetry } = JSON.parse(value);
    if (checkRetry && this.answerChecks)
      queueMicrotask(() => this.receive({ readyRetry: checkRetry }));
  }
  receive(value: object) {
    this.dispatchEvent(
      new MessageEvent("message", { data: JSON.stringify(value) }),
    );
  }
}
class Peer extends EventTarget {
  transferBusy = false;
  currentLocalDescription?: RTCSessionDescriptionInit;
  remoteDescription?: RTCSessionDescriptionInit;
  iceConnectionState: RTCIceConnectionState = "new";
  signalingState = "stable";
  config: RTCConfiguration = direct;
  selected = "relay";
  restarts = 0;
  channel = new Channel();
  getConfiguration() {
    return this.config;
  }
  setConfiguration(value: RTCConfiguration) {
    this.config = value;
  }
  restartIce() {
    this.restarts++;
  }
  createDataChannel() {
    return this.channel;
  }
  async getStats() {
    return new Map<string, object>([
      ["transport", { type: "transport", selectedCandidatePairId: "pair" }],
      [
        "pair",
        {
          type: "candidate-pair",
          id: "pair",
          localCandidateId: "local",
          remoteCandidateId: "remote",
        },
      ],
      ["local", { type: "local-candidate", candidateType: this.selected }],
      ["remote", { type: "remote-candidate", candidateType: "host" }],
    ]);
  }
}
function fixture(
  caller: RTCConfiguration = direct,
  initialRole?: "offer" | "answer",
  issuedAfter?: Promise<void>,
) {
  const pc = new Peer(),
    events: string[] = [],
    incoming: object[] = [];
  let directProofs = 0;
  let requests = 0,
    returns = 0;
  if (initialRole) pc.currentLocalDescription = { type: initialRole };
  const path = new DirectFirstRelay(
    pc as unknown as RTCPeerConnection,
    {
      authenticated: () => pc.iceConnectionState === "connected",
      transferActive: () => pc.transferBusy,
      initiator: true,
      onDirectDelivery: () => {
        directProofs++;
      },
      incomingSignal: async (frame) => {
        incoming.push(frame);
      },
      observe: (stage) => events.push(stage),
      issuer: () => ({
        requestRelay: async () => {
          requests++;
          if (issuedAfter) await issuedAfter;
          return grant;
        },
        returnRelay: async (issued) => {
          // Both HTTP issuers capture the returned handle and refuse lookalikes.
          if (issued !== grant) throw new Error("Unrecognized grant handle");
          returns++;
        },
      }),
    },
    caller,
  );
  return {
    pc,
    path,
    events,
    incoming,
    directProofs: () => directProofs,
    counts: () => [requests, returns],
  };
}
describe("direct-first ICE", () => {
  test("a closed generation returns its existing grant exactly once", async () => {
    const { pc, path, counts } = fixture();
    pc.iceConnectionState = "failed";
    await path.fallback();
    path.stop();
    path.stop();
    await tick();
    expect(counts()).toEqual([1, 1]);
  });
  test("a grant issued while its transport closes is returned without applying TURN", async () => {
    const release = Promise.withResolvers<void>();
    const { pc, path, counts } = fixture(direct, "offer", release.promise);
    pc.iceConnectionState = "failed";
    const pending = path.fallback();
    path.stop();
    release.resolve();
    await pending;
    expect(counts()).toEqual([1, 1]);
    expect(pc.restarts).toBe(0);
    expect(pc.config.iceServers).toEqual(direct.iceServers);
  });
  test("the original answerer stages its own TURN configuration without swapping DTLS roles", async () => {
    const { pc, path, counts } = fixture(direct, "answer");
    try {
      pc.iceConnectionState = "failed";
      await path.fallback();
      expect(pc.config.iceServers).toEqual([...direct.iceServers, grant]);
      expect(pc.restarts).toBe(0);
      expect(counts()).toEqual([1, 0]);
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      path.restartAfterConfigurationChange();
      expect(pc.channel.sent.map((s) => JSON.parse(s))).toEqual([
        { retryDirect: true },
      ]);
      pc.channel.receive({ retryDirect: true });
      await tick();
      expect(pc.restarts).toBe(0);
    } finally {
      path.stop();
    }
  });
  test("the original offerer coalesces authenticated requests to retry the direct path", async () => {
    const { pc, path, counts } = fixture(direct, "offer");
    try {
      pc.iceConnectionState = "failed";
      await path.fallback();
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      pc.channel.receive({ retryDirect: true });
      pc.channel.receive({ retryDirect: true });
      await tick();
      expect(counts()).toEqual([1, 0]);
      expect(pc.restarts).toBe(2);
    } finally {
      path.stop();
    }
  });
  test("a scheduled ICE retry waits for the ongoing message channel and then runs automatically", async () => {
    const { pc, path } = fixture(direct, "offer");
    try {
      pc.iceConnectionState = "failed";
      await path.fallback();
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      pc.transferBusy = true;
      path.transferActivity();
      pc.channel.receive({ retryDirect: true });
      await tick();
      expect(pc.restarts).toBe(1);
      pc.transferBusy = false;
      path.transferEnded();
      await new Promise((resolve) => setTimeout(resolve, 2100));
      expect(pc.restarts).toBe(2);
    } finally {
      path.stop();
    }
  });
  test("a direct retry needs the other browser's current idle acknowledgement", async () => {
    const { pc, path } = fixture(direct, "offer");
    try {
      pc.channel.answerChecks = false;
      pc.iceConnectionState = "failed";
      await path.fallback();
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      // A stale native channel that has made no progress cannot block repair.
      pc.transferBusy = true;
      pc.channel.receive({ retryDirect: true });
      await tick();
      const { checkRetry } = JSON.parse(pc.channel.sent.at(-1)!);
      expect(checkRetry).toBeString();
      pc.channel.receive({ readyRetry: crypto.randomUUID() });
      await tick();
      expect(pc.restarts).toBe(1);
      pc.channel.receive({ readyRetry: checkRetry });
      pc.channel.receive({ readyRetry: checkRetry });
      await tick();
      expect(pc.restarts).toBe(2);
    } finally {
      path.stop();
    }
  });
  test("the answerer holds the retry while its own outgoing transfer opens", async () => {
    const { pc, path } = fixture(direct, "answer");
    try {
      pc.iceConnectionState = "failed";
      await path.fallback();
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      pc.transferBusy = true;
      path.transferActivity();
      const nonce = crypto.randomUUID();
      pc.channel.receive({ checkRetry: nonce });
      await tick();
      expect(pc.channel.sent).toEqual([]);
      pc.transferBusy = false;
      path.transferEnded();
      await new Promise((resolve) => setTimeout(resolve, 2100));
      expect(pc.channel.sent.map((s) => JSON.parse(s))).toEqual([
        { readyRetry: nonce },
      ]);
      expect(pc.restarts).toBe(0);
    } finally {
      path.stop();
    }
  });
  test("keeps the existing relay in the answer to an authenticated direct-path retry", async () => {
    const { pc, path, incoming, counts } = fixture();
    try {
      pc.iceConnectionState = "failed";
      await path.fallback();
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      const sdp =
        "v=0\r\na=fingerprint:sha-256 " +
        Array(32).fill("12").join(":") +
        "\r\n";
      pc.remoteDescription = { type: "answer", sdp };
      const candidate = "candidate:1 1 UDP 42 203.0.113.1 58478 typ relay";
      const offer = {
        description: {
          type: "offer",
          sdp: sdp + "a=ice-ufrag:new\r\na=" + candidate + "\r\n",
        },
      };
      const trickled = { candidate: { candidate, sdpMid: "0" } };
      pc.channel.receive(offer);
      pc.channel.receive(trickled);
      await tick();
      expect(incoming).toEqual([offer, trickled]);
      expect(counts()).toEqual([1, 0]);
      expect(pc.config.iceServers).toEqual([...direct.iceServers, grant]);
      expect(pc.restarts).toBe(1);
    } finally {
      path.stop();
    }
  });
  test("a custom relay asks for no grant and a mixed pair still enforces the hosted file limit", async () => {
    const custom = {
      urls: "turn:localhost:5348",
      username: "local",
      credential: "custom",
    };
    const { pc, path, counts } = fixture({
      iceServers: [...direct.iceServers, custom],
    });
    try {
      pc.iceConnectionState = "failed";
      await path.fallback();
      expect(counts()).toEqual([0, 0]);
      expect(pc.config.iceServers).toContainEqual({
        ...custom,
        urls: [custom.urls],
      });
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      expect(() =>
        path.reservePayload(MAX_HOSTED_RELAY_FILE_BYTES + 1),
      ).toThrow("direct");
      pc.channel.receive({ customRelayOnly: true });
      await tick();
      expect(
        path.reservePayload(MAX_HOSTED_RELAY_FILE_BYTES + 1),
      ).toBeUndefined();
    } finally {
      path.stop();
    }
  });
  test("a healthy direct connection never requests a relay", async () => {
    const { pc, path, counts } = fixture();
    try {
      pc.iceConnectionState = "connected";
      await path.fallback();
      expect(counts()).toEqual([0, 0]);
      expect(pc.restarts).toBe(0);
    } finally {
      path.stop();
    }
  });
  test("files exceeding 1 MiB keep the generation direct until receipt", async () => {
    const { pc, path, counts } = fixture();
    try {
      pc.iceConnectionState = "failed";
      const release = path.reservePayload(MAX_HOSTED_RELAY_FILE_BYTES + 1)!;
      await path.fallback();
      expect(counts()).toEqual([0, 0]);
      expect(path.acceptsRelay).toBe(false);
      release();
      await path.fallback();
      expect(counts()).toEqual([1, 0]);
      expect(() =>
        path.reservePayload(MAX_HOSTED_RELAY_FILE_BYTES + 1),
      ).toThrow("direct");
      expect(path.reservePayload(MAX_HOSTED_RELAY_FILE_BYTES)).toBeUndefined();
    } finally {
      path.stop();
    }
  });
  test("an ordinary repair during checking waits for the full direct attempt", async () => {
    const { pc, path, counts } = fixture();
    try {
      pc.iceConnectionState = "checking";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      await path.fallback();
      expect(counts()).toEqual([0, 0]);
      expect(path.acceptsRelay).toBe(false);
      await new Promise((resolve) => setTimeout(resolve, 8100));
      expect(counts()).toEqual([1, 0]);
    } finally {
      path.stop();
    }
  }, 10000);
  test("one fallback and a retry with the same grant until direct delivery is proved", async () => {
    const { pc, path, counts, events, directProofs } = fixture();
    try {
      pc.iceConnectionState = "failed";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      await path.fallback();
      await tick();
      expect(counts()).toEqual([1, 0]);
      expect(pc.config.iceServers).toHaveLength(2);
      pc.iceConnectionState = "connected";
      pc.dispatchEvent(new Event("iceconnectionstatechange"));
      path.authenticated();
      await new Promise((resolve) => setTimeout(resolve, 5100));
      expect(pc.restarts).toBe(2);
      expect(pc.config.iceServers).toEqual([...direct.iceServers, grant]);
      expect(pc.channel.sent.map((s) => JSON.parse(s))).toEqual([
        { checkRetry: expect.any(String) },
      ]);
      pc.selected = "host";
      pc.channel.dispatchEvent(new Event("open"));
      await tick();
      const { ping } = JSON.parse(pc.channel.sent.at(-1)!);
      expect(ping).toBeString();
      expect(counts()).toEqual([1, 0]);
      pc.channel.receive({ ack: "not-the-challenge" });
      await tick();
      expect(counts()).toEqual([1, 0]);
      pc.selected = "relay";
      pc.channel.receive({ ack: ping });
      await tick();
      expect(counts()).toEqual([1, 0]);
      pc.selected = "host";
      pc.channel.dispatchEvent(new Event("open"));
      await tick();
      const fresh = JSON.parse(pc.channel.sent.at(-1)!).ping;
      expect(fresh).not.toBe(ping);
      expect(directProofs()).toBe(0);
      pc.channel.receive({ ping });
      await tick();
      expect(JSON.parse(pc.channel.sent.at(-1)!)).toEqual({ ack: ping });
      pc.channel.receive({ ack: fresh });
      await tick();
      expect(counts()).toEqual([1, 1]);
      pc.channel.receive({ ack: fresh });
      await tick();
      expect(directProofs()).toBe(1);
      expect(pc.config.iceServers).toEqual(direct.iceServers);
      expect(events).toEqual([
        "relay-requested",
        "relay-granted",
        "path-upgraded",
      ]);
    } finally {
      path.stop();
    }
  }, 8000);
});
test("the named issuer ties the signed grant to the proved socket, account and request", async () => {
  const frames: Record<string, string>[] = [];
  const socket = Object.assign(new EventTarget(), {
    url: "ws://localhost:5349/ws",
    send(text: string) {
      const frame = JSON.parse(text);
      frames.push(frame);
      const reply = {
        type: frame.type,
        protocolVersion: 7 as const,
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
  } as KeyPair;
  let signatureInput = "";
  let closing: (() => void) | undefined;
  const issuer = createSignalingRelayIssuer({
    channel: socket,
    host: new URL(socket.url).host,
    protocolVersion: 7,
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
