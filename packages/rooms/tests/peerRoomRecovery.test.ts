import { expect, test } from "bun:test";
import {
  PeerRoomRecovery,
  type PeerRecoveryHandlers,
} from "../src/peerRoomRecovery";

class Wire {
  readyState = "open";
  bufferedAmount = 0;
  frames: Uint8Array[] = [];
  other?: Wire;
  onmessage?: (event: { data: ArrayBuffer }) => void;
  send(bytes: Uint8Array) {
    const copy = Uint8Array.from(bytes);
    this.frames.push(copy);
    setTimeout(() => this.other?.onmessage?.({ data: copy.buffer }), 0);
  }
  close() {
    this.readyState = "closed";
  }
}

test("recovery through a shared room authenticates the original pair before disclosing ICE", async () => {
  const nativeBus = globalThis.BroadcastChannel;
  const routes: PeerRoomRecovery[] = [];
  const calls: string[] = [];
  const direct = new Map<string, boolean>();
  const consent = new Set<string>();
  const prefix = crypto.randomUUID();
  const wait = (ms: number) =>
    new Promise((resolve) => setTimeout(resolve, ms));
  const create = async (
    device: string,
    room: string,
    wire: Wire,
    first: boolean,
  ) => {
    const name = device + "/" + room;
    direct.set(name, true);
    consent.add(name);
    const h: PeerRecoveryHandlers = {
      eligible: () => consent.has(name),
      carrier: async () => (direct.get(name) ? "direct" : undefined),
      preferOffer: first,
      offer: async () => {
        calls.push(name + "/offer");
        return { type: "offer", sdp: "private candidate from " + name };
      },
      answer: async (_, sdp) => {
        calls.push(name + "/answer");
        expect(sdp.sdp).toBe("private candidate from alice/A");
        return { type: "answer", sdp: "private answer from " + name };
      },
      accept: async (_, sdp) => {
        calls.push(name + "/accept");
        expect(sdp.sdp).toBe("private answer from bob/A");
      },
    };
    // Each device has its own same-origin tab bus. Only the paired RTC
    // wires cross between the three simulated devices.
    globalThis.BroadcastChannel = class extends nativeBus {
      constructor(channel: string) {
        super(prefix + device + channel);
      }
    };
    try {
      const route = await PeerRoomRecovery.create(
        { createDataChannel: () => wire } as unknown as RTCPeerConnection,
        {
          exportSecret: async (direction: string) =>
            new Uint8Array(
              await crypto.subtle.digest(
                "SHA-256",
                new TextEncoder().encode(room + "/" + direction),
              ),
            ),
        },
        first,
        room,
        h,
      );
      routes.push(route);
      return route;
    } finally {
      globalThis.BroadcastChannel = nativeBus;
    }
  };
  const pair = async (room: string, remote: string) => {
    const alice = new Wire(),
      other = new Wire();
    alice.other = other;
    other.other = alice;
    return {
      alice,
      other,
      source: await create("alice", room, alice, true),
      target: await create(remote, room, other, false),
    };
  };
  try {
    const a = await pair("A", "bob"),
      b = await pair("B", "bob"),
      c = await pair("C", "carol");
    a.alice.close();
    a.other.close();
    await a.source.search(false);
    for (let i = 0; i < 100 && !calls.includes("alice/A/accept"); i++)
      await wait(10);
    expect(calls).toEqual(["alice/A/offer", "bob/A/answer", "alice/A/accept"]);
    expect(b.alice.frames.length).toBeGreaterThan(1);
    expect(b.other.frames.length).toBeGreaterThan(1);
    // An unrelated contact receives a padded, opaque probe and no SDP.
    expect(c.alice.frames.map((f) => f.length)).toEqual([188]);
    expect(c.other.frames).toHaveLength(0);
    for (const frame of [
      ...b.alice.frames,
      ...b.other.frames,
      ...c.alice.frames,
    ])
      expect(new TextDecoder().decode(frame)).not.toContain(
        "private candidate",
      );
    const accepted = calls.length;
    for (const frame of [...b.alice.frames]) b.alice.send(frame);
    await wait(80);
    expect(calls).toHaveLength(accepted);
    consent.delete("bob/A");
    await a.source.search(true);
    await wait(80);
    expect(calls).toHaveLength(accepted);
  } finally {
    for (const route of routes) route.close();
  }
});
