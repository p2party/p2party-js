import "./support/environment";
import { describe, expect, test } from "bun:test";
import {
  HELLO,
  MAX_RECORD,
  START,
  Inbox,
  VolunteerLink,
  fingerprint,
  limitBytes,
  peerAborted,
  validateContact,
} from "../src/volunteerChannels";
import {
  VOLUNTEER_MAX_BYTES,
  VOLUNTEER_DEFAULT_BYTES,
  createVolunteerRelay,
  type VolunteerStatus,
} from "../src/volunteerTransport";

describe("volunteer transport boundaries", () => {
  test("opening an offline relay allocates no peer connections and expires", async () => {
    const states: VolunteerStatus[] = [];
    const problems: string[] = [];
    const relay = createVolunteerRelay({
      expiresAt: Date.now() + 60,
      onStatus: (s) => states.push(s),
      onError: (problem) => problems.push(problem),
    });
    expect(states).toEqual(["waiting"]);
    await Bun.sleep(85);
    expect(states).toEqual(["waiting", "expired"]);
    // The page hears a code, never a sentence.
    expect(problems).toEqual(["expired"]);
    await expect(relay.createOffer("initiator")).rejects.toThrow("expired");
    relay.close();
    expect(states.at(-1)).toBe("expired");
  });
  test("byte limits default, accept a smaller cap, and reject unsafe values", () => {
    expect(limitBytes()).toBe(VOLUNTEER_DEFAULT_BYTES);
    expect(limitBytes(1)).toBe(1);
    for (const n of [0, -1, 0.1, NaN, Infinity, VOLUNTEER_MAX_BYTES + 1])
      expect(() => limitBytes(n)).toThrow();
    expect(() => createVolunteerRelay({ expiresAt: Date.now() - 1 })).toThrow(
      "expired",
    );
  });
  test("contact roles and certificate pin lengths are checked", () => {
    const card = {
      version: 1,
      role: "initiator",
      identity: "ab".repeat(32),
      fingerprint: "cd".repeat(32),
    } as const;
    expect(() => validateContact(card, "initiator")).not.toThrow();
    expect(() => validateContact(card, "responder")).toThrow();
    expect(() =>
      validateContact({ ...card, identity: "?" }, "initiator"),
    ).toThrow();
  });
  test("an invitation can offer only one pinned data channel", () => {
    const base = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
    const cert =
      "a=fingerprint:sha-256 " + Array(32).fill("a2").join(":") + "\r\n";
    const offer = { type: "offer", sdp: base + cert } as const;
    expect(fingerprint(offer, "offer")).toBe("a2".repeat(32));
    expect(() => fingerprint(offer, "answer")).toThrow();
    expect(() => fingerprint({ ...offer, sdp: base }, "offer")).toThrow();
    expect(() =>
      fingerprint(
        { ...offer, sdp: offer.sdp + "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n" },
        "offer",
      ),
    ).toThrow();
  });
  test("records stay ordered and a slow consumer cannot grow the receive queue", async () => {
    const inbox = new Inbox(),
      controller = new AbortController();
    const wait = inbox.read(3, controller.signal);
    inbox.push(Uint8Array.of(3, 19));
    expect([...(await wait)]).toEqual([19]);
    for (let i = 0; i < 4; i++) inbox.push(new Uint8Array(MAX_RECORD));
    expect(() => inbox.push(new Uint8Array(1))).toThrow("buffer");
    inbox.clear();
    const pending = inbox.read(4, controller.signal);
    controller.abort(new Error("left"));
    await expect(pending).rejects.toThrow("left");
  });
});

// A volunteer forwards each record to the other person's link at once. When
// that link already holds as much unsent data as it may, the record cannot
// go: the introduction ends with its own code, which a page words as
// 0.24.1 did ("Your forwarding limit was reached."), not as any failure.
describe("a volunteer that cannot forward a record", () => {
  type Channel = {
    label: string;
    readyState: string;
    bufferedAmount: number;
    sent: number[];
    onmessage?: (event: { data: ArrayBuffer }) => void;
  };
  const pin = Array.from({ length: 32 }, () => "AB").join(":");
  const sdp = `v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 ${pin}\r\na=setup:actpass\r\na=candidate:1 1 udp 2122260223 192.168.1.10 50000 typ host\r\n`;

  test("ends the introduction as `buffer` when the other link is full", async () => {
    const channels: Channel[] = [];
    const previous = globalThis.RTCPeerConnection;
    globalThis.RTCPeerConnection = class extends EventTarget {
      iceGatheringState = "complete";
      iceConnectionState = "new";
      connectionState = "new";
      localDescription?: { type: string; sdp: string };
      createDataChannel(label: string) {
        const channel = {
          label,
          ordered: true,
          maxPacketLifeTime: null,
          maxRetransmits: null,
          readyState: "open",
          bufferedAmount: 0,
          sent: [] as number[],
          send(bytes: Uint8Array) {
            this.sent.push(bytes[0]!);
          },
          close() {},
        };
        channels.push(channel);
        return channel;
      }
      async createOffer() {
        return { type: "offer", sdp };
      }
      async setLocalDescription(description: { type: string; sdp: string }) {
        this.localDescription = description;
      }
      close() {}
    } as unknown as typeof RTCPeerConnection;
    try {
      const problems: string[] = [];
      const relay = createVolunteerRelay({
        onError: (problem) => problems.push(problem),
      });
      await relay.createOffer("initiator");
      await relay.createOffer("responder");
      const [initiator, responder] = channels as [Channel, Channel];
      const deliver = (channel: Channel, bytes: number[]) =>
        channel.onmessage!({ data: Uint8Array.from(bytes).buffer });
      deliver(initiator, [START, 0]);
      deliver(responder, [START, 1]);
      // Both started: the volunteer told each it forwards.
      expect([initiator.sent, responder.sent]).toEqual([[1], [1]]);
      responder.bufferedAmount = 4 * MAX_RECORD;
      deliver(initiator, [HELLO, 1, 2, 3]);
      expect(problems).toEqual(["buffer"]);
      expect(responder.sent).toEqual([1]);
      relay.close();
    } finally {
      globalThis.RTCPeerConnection = previous;
    }
  });
});

// What each engine reported when the other tab reloaded (a local test of
// 8 December 2026): the same abort, with the cause code only in Chromium.
describe("a link the other end closed on purpose", () => {
  const abort = "User-Initiated Abort, reason=Close called";
  test("is recognised with Chromium's cause code and without it", () => {
    const failure = { errorDetail: "sctp-failure" } as const;
    expect(peerAborted({ ...failure, sctpCauseCode: 12, message: abort })).toBe(
      true,
    );
    // Firefox and WebKit.
    expect(
      peerAborted({ ...failure, sctpCauseCode: null, message: abort }),
    ).toBe(true);
    expect(
      peerAborted({ ...failure, sctpCauseCode: null, message: "No route" }),
    ).toBe(false);
    expect(peerAborted({ ...failure, sctpCauseCode: 13, message: abort })).toBe(
      false,
    );
    expect(
      peerAborted({
        errorDetail: "data-channel-failure",
        sctpCauseCode: null,
        message: abort,
      }),
    ).toBe(false);
    expect(peerAborted(null)).toBe(false);
  });
  test("counts only while the connection itself still stands", () => {
    type Fake = {
      onerror?: (event: { error: unknown }) => void;
      onclose?: () => void;
    };
    const previous = globalThis.RTCPeerConnection;
    let channel: Fake | undefined;
    let state = "connected";
    globalThis.RTCPeerConnection = class {
      get connectionState() {
        return state;
      }
      createDataChannel() {
        channel = {
          label: "p2party",
          ordered: true,
          maxPacketLifeTime: null,
          maxRetransmits: null,
          close() {},
        } as Fake;
        return channel;
      }
      close() {}
    } as unknown as typeof RTCPeerConnection;
    try {
      const open = (label: string) => {
        const failures: string[] = [];
        const link = new VolunteerLink({
          initiator: true,
          label,
          onRecord() {},
          onFailure: (message) => failures.push(message),
        });
        return { link, failures };
      };
      const error = {
        errorDetail: "sctp-failure",
        sctpCauseCode: null,
        message: abort,
      };
      const closed = open("p2party");
      channel!.onerror!({ error });
      expect(closed.link.closedByPeer).toBe(true);
      expect(closed.failures).toEqual(["The data channel was interrupted."]);

      state = "disconnected";
      const interrupted = open("p2party");
      channel!.onerror!({ error });
      expect(interrupted.link.closedByPeer).toBe(false);
    } finally {
      globalThis.RTCPeerConnection = previous;
    }
  });
});
