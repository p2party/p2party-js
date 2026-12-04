import { describe, expect, test } from "bun:test";

import {
  decodePrekeyControlFrame,
  encodePrekeyControlFrame,
  MAX_PREKEY_CONTROL_PACKET,
} from "../../src/handlers/prekeyControlFrame";
import {
  prekeyPoolTarget,
  watchPrekeyPoolTarget,
} from "../../src/handlers/prekeyPoolTarget";
import { reportIceStats } from "../../src/utils/iceObservation";
import {
  FRAME_TYPE_PREKEY_CONTROL,
  WIRE_CHUNK_FRAME_LEN,
} from "../../src/utils/constants";

describe("named prekey control frames", () => {
  test("immediate frames are exact; scheduled frames fill one uniform cell", () => {
    const packet = Uint8Array.of(1, 2, 3, 4);
    const immediate = encodePrekeyControlFrame(packet, false);
    expect(immediate[0]).toBe(FRAME_TYPE_PREKEY_CONTROL);
    expect(immediate.length).toBe(5 + packet.length);
    expect(decodePrekeyControlFrame(immediate, false)).toEqual(packet);
    // The same bytes are not a cover-lane cell.
    expect(decodePrekeyControlFrame(immediate, true)).toBeNull();

    const scheduled = encodePrekeyControlFrame(packet, true);
    expect(scheduled.length).toBe(WIRE_CHUNK_FRAME_LEN);
    expect(decodePrekeyControlFrame(scheduled, true)).toEqual(packet);
    expect(decodePrekeyControlFrame(scheduled, false)).toBeNull();

    // Non-canonical padding, surplus bytes and impossible lengths fail.
    const padded = scheduled.slice();
    padded[WIRE_CHUNK_FRAME_LEN - 1] = 1;
    expect(decodePrekeyControlFrame(padded, true)).toBeNull();
    expect(
      decodePrekeyControlFrame(Uint8Array.of(...immediate, 0), false),
    ).toBeNull();
    const long = immediate.slice();
    new DataView(long.buffer).setUint32(1, 99);
    expect(decodePrekeyControlFrame(long, false)).toBeNull();
    const empty = immediate.slice(0, 5);
    expect(decodePrekeyControlFrame(empty, false)).toBeNull();
    const wrongType = immediate.slice();
    wrongType[0] = 2;
    expect(decodePrekeyControlFrame(wrongType, false)).toBeNull();
    expect(() =>
      encodePrekeyControlFrame(
        new Uint8Array(MAX_PREKEY_CONTROL_PACKET + 1),
        true,
      ),
    ).toThrow("does not fit");
  });
});

class FakeStats {
  readonly rows = new Map<string, Record<string, unknown>>();
  constructor(localType: string, remoteType: string) {
    this.rows.set("t", { type: "transport", selectedCandidatePairId: "p" });
    this.rows.set("p", {
      id: "p",
      type: "candidate-pair",
      localCandidateId: "l",
      remoteCandidateId: "r",
      state: "succeeded",
      nominated: true,
    });
    this.rows.set("l", { type: "local-candidate", candidateType: localType });
    this.rows.set("r", { type: "remote-candidate", candidateType: remoteType });
  }
  get(id: string) {
    return this.rows.get(id);
  }
  forEach(callback: (row: Record<string, unknown>, key: string) => void) {
    for (const [key, row] of this.rows) callback(row, key);
  }
}

class FakePath extends EventTarget {
  iceConnectionState: RTCIceConnectionState = "connected";
  relayPath = { acceptsRelay: false };
  stats = new FakeStats("host", "srflx");
  getStats = async () => this.stats as unknown as RTCStatsReport;
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 5));

describe("named prekey pool size by path", () => {
  test("two on a pair through a relay, seven on a direct pair", () => {
    expect(
      prekeyPoolTarget({ localType: "relay", remoteType: "host" }, false),
    ).toBe(2);
    expect(
      prekeyPoolTarget({ localType: "host", remoteType: "relay" }, false),
    ).toBe(2);
    expect(
      prekeyPoolTarget({ localType: "srflx", remoteType: "prflx" }, true),
    ).toBe(7);
    // Unknown pair: a transport that may relay is sized as relayed.
    expect(prekeyPoolTarget(undefined, true)).toBe(2);
    expect(prekeyPoolTarget(undefined, false)).toBe(7);
  });

  test("the target follows the selected pair across path changes", async () => {
    const path = new FakePath();
    const stop = new AbortController();
    let changes = 0;
    const target = watchPrekeyPoolTarget(path, () => changes++, stop.signal);
    // Before a sample, a direct-first transport without TURN is direct.
    expect(target()).toBe(7);
    await settle();
    expect(target()).toBe(7);
    expect(changes).toBe(0);

    // The TURN fallback took over: an ICE restart reconnects on a relay pair.
    path.relayPath.acceptsRelay = true;
    path.stats = new FakeStats("relay", "srflx");
    path.dispatchEvent(new Event("iceconnectionstatechange"));
    await settle();
    expect(target()).toBe(2);
    expect(changes).toBe(1);

    // Another component's getStats() sample reports a direct pair.
    reportIceStats(
      path as unknown as RTCPeerConnection,
      new FakeStats("host", "host") as unknown as RTCStatsReport,
    );
    expect(target()).toBe(7);
    expect(changes).toBe(2);

    // After the edge ends nothing is observed.
    stop.abort();
    reportIceStats(
      path as unknown as RTCPeerConnection,
      new FakeStats("relay", "relay") as unknown as RTCStatsReport,
    );
    path.dispatchEvent(new Event("iceconnectionstatechange"));
    await settle();
    expect(changes).toBe(2);
  });

  test("a relay-only transport without stats starts relayed", () => {
    const target = watchPrekeyPoolTarget(
      { createdRelayOnly: true },
      () => {},
      new AbortController().signal,
    );
    expect(target()).toBe(2);
  });
});
