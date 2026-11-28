import { afterEach, beforeAll, describe, expect, test } from "bun:test";

import {
  claimRatchetGate,
  openRatchetGate,
  resetRatchetGate,
} from "../../src/handlers/ratchetGate";
import {
  MAX_PARKED_PRE_AUTH_BYTES,
  MAX_PRE_AUTH_CHANNELS_PER_EDGE,
  WIRE_CHUNK_FRAME_LEN,
} from "../../src/utils/constants";

import type {
  IRTCDataChannel,
  IRTCPeerConnection,
} from "../../src/api/webrtc/interfaces";
import type { RatchetGateLease } from "../../src/handlers/ratchetGate";

// SEC-SDK-5: frames that arrive on an edge before this side's gate opens are
// parked within one budget for the whole EDGE, not one per channel, and only
// MAX_PRE_AUTH_CHANNELS_PER_EDGE channels opened before the gate opens may park
// at all. Per channel, one unauthenticated peer could pin the ceiling on each
// of its 64 message channels (about 268 MB).

// handleOpenChannel reaches the Redux store, whose keyPair slice reads
// localStorage at module initialisation.
const localStorageMemory: Record<string, string> = {};
(globalThis as unknown as { localStorage?: Storage }).localStorage ??= {
  getItem: (key: string) =>
    key in localStorageMemory ? localStorageMemory[key] : null,
  setItem: (key: string, value: string) => {
    localStorageMemory[key] = String(value);
  },
  removeItem: (key: string) => {
    delete localStorageMemory[key];
  },
  clear: () => {
    for (const key of Object.keys(localStorageMemory))
      delete localStorageMemory[key];
  },
  key: () => null,
  length: 0,
} as Storage;

let handleOpenChannel: (typeof import("../../src/handlers/handleOpenChannel"))["handleOpenChannel"];
let MAX_MESSAGE_CHANNELS_PER_EDGE: number;
let compileChannelMessageLabel: (typeof import("../../src/utils/channelLabel"))["compileChannelMessageLabel"];
let DEFAULT_ROOM_POLICY_V1: (typeof import("../../src/roomPolicy"))["DEFAULT_ROOM_POLICY_V1"];

beforeAll(async () => {
  await import("../../src/store");
  ({ handleOpenChannel, MAX_MESSAGE_CHANNELS_PER_EDGE } =
    await import("../../src/handlers/handleOpenChannel"));
  ({ compileChannelMessageLabel } =
    await import("../../src/utils/channelLabel"));
  ({ DEFAULT_ROOM_POLICY_V1 } = await import("../../src/roomPolicy"));
});

const ROOM_ID = "00000000-0000-4000-8000-0000000000b8";
const PEER_ID = "00000000-0000-4000-8000-0000000000b9";
const SELF_PUBLIC_KEY = `${"00".repeat(31)}01`;
const PEER_PUBLIC_KEY = "ff".repeat(32);

afterEach(() => {
  resetRatchetGate(ROOM_ID, PEER_ID);
});

const fakeApi = () =>
  ({
    dispatch: () => ({ unwrap: async () => undefined }),
    getState: () => ({
      keyPair: {
        peerId: "00000000-0000-4000-8000-000000000001",
        publicKey: SELF_PUBLIC_KEY,
        secretKey: "",
        challengeId: "",
        challenge: "",
        signature: "",
      },
      rooms: [
        {
          id: ROOM_ID,
          url: "b8".repeat(32),
          rtcConfig: { iceServers: [] },
          signalingActive: true,
          policy: DEFAULT_ROOM_POLICY_V1,
          peers: [{ peerId: PEER_ID, peerPublicKey: PEER_PUBLIC_KEY }],
          channels: [],
          messages: [],
        },
      ],
      signalingServer: {
        isConnected: true,
        isEstablishingConnection: false,
        isVerified: true,
        serverUrl: "wss://signal.example/ws",
      },
    }),
  }) as unknown as Parameters<typeof handleOpenChannel>[1];

interface OpenedChannel {
  channel: IRTCDataChannel;
  closes: { count: number };
  deliver: (frame: Uint8Array) => Promise<void>;
}

/** One edge whose gate is pending on `lease`, and a way to open channels on it. */
const pendingEdge = (lease: RatchetGateLease) => {
  const epc = {
    roomId: ROOM_ID,
    withPeerId: PEER_ID,
    withPeerPublicKey: PEER_PUBLIC_KEY,
    connectionState: "connected",
    ratchetGateLease: lease,
    close: () => undefined,
  } as unknown as IRTCPeerConnection;
  let next = 0;
  const open = async (): Promise<OpenedChannel> => {
    const root = (next++).toString(16).padStart(128, "a");
    const closes = { count: 0 };
    let state: RTCDataChannelState = "open";
    const channel = {
      label: await compileChannelMessageLabel("chat", root),
      binaryType: "blob",
      withPeerId: PEER_ID,
      roomIds: [ROOM_ID],
      bufferedAmount: 0,
      get readyState() {
        return state;
      },
      send: () => undefined,
      close: () => {
        closes.count += 1;
        state = "closed";
      },
    } as unknown as IRTCDataChannel;
    const opened = await handleOpenChannel(
      { channel, epc, roomId: ROOM_ID, dataChannels: [] },
      fakeApi(),
    );
    return {
      channel: opened,
      closes,
      deliver: (frame) =>
        (opened.onmessage as (event: MessageEvent) => Promise<void>)({
          data: frame.buffer.slice(
            frame.byteOffset,
            frame.byteOffset + frame.byteLength,
          ),
        } as MessageEvent),
    };
  };
  return { epc, open };
};

// An unrecognised type byte: past the guard such a frame is logged as "Wrong
// data length received" and dropped, so the log tells admitted frames apart.
const UNROUTED_FRAME_TYPE = 0x7f;
const fullCell = (): Uint8Array => {
  const frame = new Uint8Array(WIRE_CHUNK_FRAME_LEN);
  frame[0] = UNROUTED_FRAME_TYPE;
  return frame;
};

const flush = async (): Promise<void> => {
  for (let i = 0; i < 50; i++) await Promise.resolve();
  await new Promise((resolve) => setTimeout(resolve, 0));
};

/** Count the frames the guard admitted (each logs "Wrong data length"). */
const withAdmissions = async <T>(
  body: (admitted: () => number) => Promise<T>,
): Promise<T> => {
  let count = 0;
  const original = console.error;
  console.error = (...args: unknown[]) => {
    if (String(args[0]).includes("Wrong data length received")) count += 1;
  };
  try {
    return await body(() => count);
  } finally {
    console.error = original;
  }
};

describe("SEC-SDK-5: the pre-authentication park is bounded per edge", () => {
  test("64 channels on one unauthenticated edge park no more than the per-edge cap in total", async () => {
    const lease = claimRatchetGate(ROOM_ID, PEER_ID);
    const edge = pendingEdge(lease);
    const channels: OpenedChannel[] = [];
    for (let i = 0; i < MAX_MESSAGE_CHANNELS_PER_EDGE; i++)
      channels.push(await edge.open());

    await withAdmissions(async () => {
      const cellsPerChannel = 3;
      const parked: boolean[] = [];
      const inFlight: Promise<void>[] = [];
      channels.forEach((opened, channelIndex) => {
        for (let k = 0; k < cellsPerChannel; k++) {
          const slot = channelIndex * cellsPerChannel + k;
          parked[slot] = true;
          inFlight.push(
            opened.deliver(fullCell()).then(() => {
              parked[slot] = false;
            }),
          );
        }
      });
      await flush();

      const stillParked = parked.filter(Boolean).length;
      expect(stillParked * WIRE_CHUNK_FRAME_LEN).toBeLessThanOrEqual(
        MAX_PARKED_PRE_AUTH_BYTES,
      );
      expect(stillParked).toBe(
        Math.floor(MAX_PARKED_PRE_AUTH_BYTES / WIRE_CHUNK_FRAME_LEN),
      );
      // Only the first MAX_PRE_AUTH_CHANNELS_PER_EDGE channels park at all.
      for (
        let i = MAX_PRE_AUTH_CHANNELS_PER_EDGE * cellsPerChannel;
        i < parked.length;
        i++
      )
        expect(parked[i]).toBe(false);
      // Nothing was closed: dropping is the refusal, as for a full park.
      expect(channels.every((opened) => opened.closes.count === 0)).toBe(true);

      openRatchetGate(ROOM_ID, PEER_ID, lease);
      await Promise.all(inFlight);
    });
  });

  test("an honest early send still survives the park", async () => {
    const lease = claimRatchetGate(ROOM_ID, PEER_ID);
    const edge = pendingEdge(lease);
    // Other channels of the same edge already hold early frames.
    const others: OpenedChannel[] = [];
    for (let i = 0; i < MAX_PRE_AUTH_CHANNELS_PER_EDGE - 1; i++)
      others.push(await edge.open());
    const honest = await edge.open();

    await withAdmissions(async (admitted) => {
      const inFlight = others.map((opened) => opened.deliver(fullCell()));
      const early = honest.deliver(fullCell());
      await flush();
      expect(admitted()).toBe(0);

      // The handshake completes: every parked frame, the honest one
      // included, is processed on its open channel.
      openRatchetGate(ROOM_ID, PEER_ID, lease);
      await Promise.all([...inFlight, early]);
      expect(admitted()).toBe(MAX_PRE_AUTH_CHANNELS_PER_EDGE);
      expect(honest.closes.count).toBe(0);
    });
  });

  test("a channel past the cap drops its early frames, stays open, and is served once the gate opens", async () => {
    const lease = claimRatchetGate(ROOM_ID, PEER_ID);
    const edge = pendingEdge(lease);
    for (let i = 0; i < MAX_PRE_AUTH_CHANNELS_PER_EDGE; i++) await edge.open();
    const extra = await edge.open();

    await withAdmissions(async (admitted) => {
      let settled = false;
      const early = extra.deliver(fullCell()).then(() => {
        settled = true;
      });
      await flush();
      expect(settled).toBe(true);
      expect(extra.closes.count).toBe(0);

      openRatchetGate(ROOM_ID, PEER_ID, lease);
      await early;
      expect(admitted()).toBe(0);
      await extra.deliver(fullCell());
      expect(admitted()).toBe(1);
      expect(extra.closes.count).toBe(0);
    });
  });

  test("a released channel gives its place back", async () => {
    const lease = claimRatchetGate(ROOM_ID, PEER_ID);
    const edge = pendingEdge(lease);
    const first = await edge.open();
    for (let i = 1; i < MAX_PRE_AUTH_CHANNELS_PER_EDGE; i++) await edge.open();
    first.channel.releaseProtocolResources?.();
    const replacement = await edge.open();

    await withAdmissions(async (admitted) => {
      let settled = false;
      const early = replacement.deliver(fullCell()).then(() => {
        settled = true;
      });
      await flush();
      expect(settled).toBe(false);

      openRatchetGate(ROOM_ID, PEER_ID, lease);
      await early;
      expect(admitted()).toBe(1);
    });
  });
});
