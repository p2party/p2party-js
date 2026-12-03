import { expect, test } from "bun:test";
import {
  observeIceConnection,
  reportIceStats,
  type IceObservation,
} from "../../src/utils/iceObservation";
import {
  observeNewRoomEdge,
  observeRoomAdmission,
  observeRoomConnection,
  reportRoomStage,
} from "../../src/utils/roomConnectionObservation";
import { boundedWindowBytes } from "../../src/blindRendezvous/prototype/windowRead";

test("ICE reports contain aggregate candidate types and the selected pair only", async () => {
  let samples = 0;
  const pc = Object.assign(new EventTarget(), {
    iceGatheringState: "gathering",
    iceConnectionState: "new",
    getStats: async () => {
      samples++;
      return new Map([
        ["transport", { type: "transport", selectedCandidatePairId: "chosen" }],
        [
          "chosen",
          {
            type: "candidate-pair",
            localCandidateId: "local",
            remoteCandidateId: "remote",
          },
        ],
        [
          "local",
          {
            type: "local-candidate",
            candidateType: "host",
            address: "2001:db8::1",
          },
        ],
        [
          "remote",
          {
            type: "remote-candidate",
            candidateType: "srflx",
            address: "192.0.2.1",
          },
        ],
      ]);
    },
  });
  const seen: IceObservation[] = [],
    controller = new AbortController();
  const peer = pc as unknown as RTCPeerConnection;
  const sampleAfterAuthentication = observeIceConnection(
    peer,
    (event) => seen.push(event),
    controller.signal,
  );
  pc.dispatchEvent(
    Object.assign(new Event("icecandidate"), {
      candidate: { type: "host", address: "2001:db8::1" },
    }),
  );
  pc.iceConnectionState = "connected";
  pc.dispatchEvent(new Event("iceconnectionstatechange"));
  expect(samples).toBe(0);
  // Named rooms and blind introductions share the handshake's own sample.
  reportIceStats(peer, await peer.getStats());
  expect(samples).toBe(1);
  expect(seen.at(-1)).toMatchObject({
    stage: "ice-connected",
    detail: {
      hostCandidates: 1,
      globalIPv6: true,
      localType: "host",
      remoteType: "srflx",
    },
  });
  expect(JSON.stringify(seen)).not.toMatch(
    /2001:db8|192\.0\.2|chosen|CandidateId/,
  );
  // A standalone session can sample once its authentication has finished.
  await sampleAfterAuthentication?.();
  expect(samples).toBe(2);
  controller.abort();
  await sampleAfterAuthentication?.();
  expect(samples).toBe(2);
  const count = seen.length;
  pc.iceConnectionState = "failed";
  pc.dispatchEvent(new Event("iceconnectionstatechange"));
  expect(seen).toHaveLength(count);
});

test("a browser’s bracketed IPv6 host candidate changes only the reported boolean", () => {
  const pc = new EventTarget();
  const seen: IceObservation[] = [];
  const controller = new AbortController();
  observeIceConnection(
    pc as RTCPeerConnection,
    (event) => seen.push(event),
    controller.signal,
  );
  for (const address of ["peer.local", "[2001:2:0:1::2]"]) {
    pc.dispatchEvent(
      Object.assign(new Event("icecandidate"), {
        candidate: { type: "host", address },
      }),
    );
  }
  expect(seen.map((event) => event.detail.globalIPv6)).toEqual([false, true]);
  expect(JSON.stringify(seen)).not.toMatch(/2001:|peer\.local/);
  controller.abort();
});

test("overlapping nominated pairs during an ICE restart cannot establish a direct path", () => {
  const pc = Object.assign(new EventTarget(), {
    iceConnectionState: "connected",
  }) as unknown as RTCPeerConnection;
  const controller = new AbortController();
  const seen: IceObservation[] = [];
  observeIceConnection(pc, (event) => seen.push(event), controller.signal);
  const stats = new Map<string, Record<string, unknown>>();
  for (const [id, candidateType] of [
    ["turn", "relay"],
    ["stun", "srflx"],
  ]) {
    stats.set(id, {
      type: "candidate-pair",
      id,
      state: "succeeded",
      nominated: true,
      localCandidateId: id + "-local",
      remoteCandidateId: "peer",
    });
    stats.set(id + "-local", { type: "local-candidate", candidateType });
  }
  stats.set("peer", { type: "remote-candidate", candidateType: "host" });
  const report = () => reportIceStats(pc, stats as unknown as RTCStatsReport);
  report();
  expect(seen.at(-1)?.detail.localType).toBeUndefined();
  stats.set("transport", {
    type: "transport",
    selectedCandidatePairId: "turn",
  });
  report();
  expect(seen.at(-1)?.detail.localType).toBe("relay");
  stats.delete("turn");
  stats.delete("transport");
  report();
  expect(seen.at(-1)?.detail.localType).toBe("srflx");
  controller.abort();
});

test("a named room only observes its own first validated receipt and stops on abort", () => {
  const controller = new AbortController(),
    seen: string[] = [];
  observeRoomConnection(
    "room A",
    (event) => seen.push(event.stage),
    controller.signal,
  );
  observeRoomAdmission("room A", "id A");
  observeNewRoomEdge("room B", "id B", new EventTarget() as RTCPeerConnection);
  reportRoomStage("id B", "first-ack");
  reportRoomStage("id A", "first-ack");
  reportRoomStage("id A", "first-ack");
  controller.abort();
  reportRoomStage("id A", "session-ready");
  expect(seen).toEqual(["admitted", "first-ack"]);
});

test("consumed store bytes include a partial window without Content-Length", async () => {
  let bytes = 0;
  const response = new Response(
    new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(Uint8Array.of(1, 2));
        c.enqueue(Uint8Array.of(3, 4, 5));
        c.close();
      },
    }),
  );
  await expect(
    boundedWindowBytes(response, 4, (n) => {
      bytes += n;
    }),
  ).rejects.toThrow("exceeds limit");
  expect(bytes).toBe(5);
});
