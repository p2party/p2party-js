import { beforeAll, describe, expect, test } from "bun:test";

import type {
  IRTCDataChannel,
  IRTCPeerConnection,
} from "../../src/api/webrtc/interfaces";
import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type { RatchetHeader } from "../../src/cryptography/ratchet";
import {
  DEFAULT_ROOM_POLICY_V1,
  type RoomPolicyV1,
} from "../../src/roomPolicy";

// The live send orchestration imports the Redux store, whose browser identity
// slice reads localStorage at module initialization. Install the minimal browser
// shim before dynamically importing it under Bun.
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

type BindTransferCipherToConnection =
  (typeof import("../../src/handlers/handleSendMessage"))["bindTransferCipherToConnection"];
let bindTransferCipherToConnection: BindTransferCipherToConnection;
let isAuthenticatedPeerCancel: (typeof import("../../src/handlers/handleSendMessage"))["isAuthenticatedPeerCancel"];
let closeTransferChannel: (typeof import("../../src/handlers/handleSendMessage"))["closeTransferChannel"];
let runWithTerminalChannelClose: (typeof import("../../src/handlers/handleSendMessage"))["runWithTerminalChannelClose"];
let runPeerSendFanout: (typeof import("../../src/handlers/handleSendMessage"))["runPeerSendFanout"];
let shouldDeleteLocalMessageAfterFailure: (typeof import("../../src/handlers/handleSendMessage"))["shouldDeleteLocalMessageAfterFailure"];
let waitForReceiptWindow: (typeof import("../../src/handlers/handleSendMessage"))["waitForReceiptWindow"];
let isResumableRebindFailure: (typeof import("../../src/handlers/handleSendMessage"))["isResumableRebindFailure"];
let coverRuntimeAdmitsScheduledJobs: (typeof import("../../src/handlers/handleSendMessage"))["coverRuntimeAdmitsScheduledJobs"];
let sendScheduled: (typeof import("../../src/handlers/handleSendMessage"))["sendScheduled"];
let OutboundMessage: (typeof import("../../src/handlers/handleSendMessage"))["OutboundMessage"];
let claimRatchetGate: (typeof import("../../src/handlers/ratchetGate"))["claimRatchetGate"];
let resetRatchetGate: (typeof import("../../src/handlers/ratchetGate"))["resetRatchetGate"];
let RATCHET_GATE_WAIT_TIMEOUT_MESSAGE: string;

beforeAll(async () => {
  // Enter the store/API cycle through its normal application root. Importing
  // handleSendMessage first would reverse that cycle and observe webrtcApi before
  // its createApi initializer has run.
  await import("../../src/store");
  ({
    bindTransferCipherToConnection,
    closeTransferChannel,
    coverRuntimeAdmitsScheduledJobs,
    isAuthenticatedPeerCancel,
    isResumableRebindFailure,
    OutboundMessage,
    runPeerSendFanout,
    runWithTerminalChannelClose,
    sendScheduled,
    shouldDeleteLocalMessageAfterFailure,
    waitForReceiptWindow,
  } = await import("../../src/handlers/handleSendMessage"));
  ({ claimRatchetGate, resetRatchetGate } =
    await import("../../src/handlers/ratchetGate"));
  ({ RATCHET_GATE_WAIT_TIMEOUT_MESSAGE } =
    await import("../../src/handlers/ratchetGateWait"));
});

describe("per-message DataChannel close semantics", () => {
  test("terminal cleanup releases a still-connecting channel before closing it", () => {
    const events: string[] = [];
    let readyState = "connecting";
    const channel = {
      get readyState() {
        return readyState;
      },
      releaseProtocolResources: () => events.push("release"),
      close() {
        events.push("close");
        readyState = "closed";
      },
    } as unknown as IRTCDataChannel;

    closeTransferChannel(channel);
    closeTransferChannel(channel);

    expect(events).toEqual(["release", "close", "release"]);
  });

  test("the normal terminal runner owns exactly one physical channel close", async () => {
    let releaseCalls = 0;
    let closeCalls = 0;
    let readyState = "open";
    const channel = {
      get readyState() {
        return readyState;
      },
      releaseProtocolResources: () => {
        releaseCalls += 1;
      },
      close: () => {
        closeCalls += 1;
        readyState = "closed";
      },
    } as unknown as IRTCDataChannel;

    const result = await runWithTerminalChannelClose(
      () => channel,
      async () => "confirmed",
    );

    expect(result).toBe("confirmed");
    expect(releaseCalls).toBe(1);
    expect(closeCalls).toBe(1);
  });

  test("a bare channel close on the same authenticated generation is an interruption", () => {
    const lease = claimRatchetGate("room", "cancel-live");
    const current = {
      ...fakeConnection("cancel-live"),
      roomId: "room",
      connectionState: "connected",
      ratchetGateLease: lease,
    } as IRTCPeerConnection;
    expect(
      isAuthenticatedPeerCancel(
        current,
        [current],
        "room",
        "cancel-live",
        lease,
        undefined,
      ),
    ).toBe(false);
  });

  test("a replacement or failed PC remains eligible for resume", () => {
    const lease = claimRatchetGate("room", "cancel-replaced");
    const old = {
      ...fakeConnection("cancel-replaced"),
      roomId: "room",
      connectionState: "closed",
      ratchetGateLease: lease,
    } as IRTCPeerConnection;
    const replacement = {
      ...fakeConnection("cancel-replaced"),
      roomId: "room",
      connectionState: "connected",
      ratchetGateLease: lease,
    } as IRTCPeerConnection;
    expect(
      isAuthenticatedPeerCancel(
        old,
        [replacement],
        "room",
        "cancel-replaced",
        lease,
        undefined,
      ),
    ).toBe(false);
  });

  // The in-place re-bind (remoteTransportChange) closes the generation's
  // per-message channels while keeping the RTCPeerConnection connected and
  // registered. Without the lease test the sender would read its own local
  // retirement as a remote cancel and abandon a resumable transfer.
  test("a retired generation on the same live PC is a resume, not a cancel", () => {
    const openedUnder = claimRatchetGate("room", "cancel-rebound");
    const current = {
      ...fakeConnection("cancel-rebound"),
      roomId: "room",
      connectionState: "connected",
      ratchetGateLease: openedUnder,
    } as IRTCPeerConnection;
    // The re-bind replaces the gate at the same room/peer key; the PC stays.
    current.ratchetGateLease = resetRatchetGate(
      "room",
      "cancel-rebound",
      new Error("Remote DTLS certificate changed"),
    );
    expect(
      isAuthenticatedPeerCancel(
        current,
        [current],
        "room",
        "cancel-rebound",
        openedUnder,
        undefined,
      ),
    ).toBe(false);
  });

  // The transport must still be the REGISTERED one for this room/peer. A
  // connection dropped from `peerConnections` (disconnect sweep, replacement)
  // can still report "connected" for as long as the application holds it, and
  // its gate lease can still be the current one when the replacement has not
  // claimed a new gate yet — neither of the other two tests fails on its own.
  test("an unregistered PC is a resume even while connected on the current generation", () => {
    const lease = claimRatchetGate("room", "cancel-unregistered");
    const current = {
      ...fakeConnection("cancel-unregistered"),
      roomId: "room",
      connectionState: "connected",
      ratchetGateLease: lease,
    } as IRTCPeerConnection;
    expect(
      isAuthenticatedPeerCancel(
        current,
        [],
        "room",
        "cancel-unregistered",
        lease,
        undefined,
      ),
    ).toBe(false);
  });

  // Every real transport is minted with a gate lease (handleConnectToPeer), so
  // an absent one means the caller lost track of the generation. Guessing
  // "cancel" there is the failure this whole predicate exists to avoid: it
  // hands the application a cancel it can act on by deleting the message.
  test("a transfer with no recorded generation is never reported as a cancel", () => {
    const lease = claimRatchetGate("room", "cancel-leaseless");
    const current = {
      ...fakeConnection("cancel-leaseless"),
      roomId: "room",
      connectionState: "connected",
      ratchetGateLease: lease,
    } as IRTCPeerConnection;
    expect(
      isAuthenticatedPeerCancel(
        current,
        [current],
        "room",
        "cancel-leaseless",
        undefined,
        undefined,
      ),
    ).toBe(false);
  });
});

const fakeConnection = (
  peerId: string,
  withRatchet = true,
): IRTCPeerConnection =>
  ({
    withPeerId: peerId,
    ratchetState: withRatchet ? {} : undefined,
  }) as IRTCPeerConnection;

const header = (marker: number): RatchetHeader => ({
  dhPub: new Uint8Array(32).fill(marker),
  N: marker,
  PN: 0,
});

const connectedAuthenticatedPeer = (peerId: string): IRTCPeerConnection =>
  ({
    ...fakeConnection(peerId),
    roomId: "room",
    connectionState: "connected",
    withPeerPublicKey: "ab".repeat(32),
  }) as IRTCPeerConnection;

describe("room-mesh send fanout", () => {
  test("a later setup failure cannot strand an earlier send or erase mixed delivery status", async () => {
    const firstPeer = connectedAuthenticatedPeer("peer-1");
    const secondPeer = connectedAuthenticatedPeer("peer-2");
    const thirdPeer = connectedAuthenticatedPeer("peer-3");
    const channels = new Map(
      [firstPeer, secondPeer, thirdPeer].map((epc) => [
        epc.withPeerId,
        { label: epc.withPeerId } as IRTCDataChannel,
      ]),
    );
    const events: string[] = [];
    let finishFirstPeer!: () => void;
    const firstPeerInFlight = new Promise<void>((resolve) => {
      finishFirstPeer = resolve;
    });

    const fanoutPromise = runPeerSendFanout(
      [
        { peerId: firstPeer.withPeerId, epc: firstPeer },
        { peerId: secondPeer.withPeerId, epc: secondPeer },
        { peerId: thirdPeer.withPeerId, epc: thirdPeer },
      ],
      async ({ peerId }) => {
        events.push(`open:${peerId}`);
        if (peerId === secondPeer.withPeerId)
          throw new Error("later open failed");
        return channels.get(peerId) as IRTCDataChannel;
      },
      async ({ peerId }) => {
        events.push(`send:${peerId}`);
        if (peerId === firstPeer.withPeerId) return firstPeerInFlight;
        throw new Error("third peer transfer failed");
      },
    );
    let reachedSharedCleanup = false;
    void fanoutPromise.then(() => {
      reachedSharedCleanup = true;
      events.push("shared-cleanup");
    });

    // Let all three setup attempts run. The fanout must remain pending because
    // peer-1's already-started transfer still owns the shared staged chunks.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(events).toEqual([
      "open:peer-1",
      "send:peer-1",
      "open:peer-2",
      "open:peer-3",
      "send:peer-3",
    ]);
    expect(reachedSharedCleanup).toBe(false);

    finishFirstPeer();
    const result = await fanoutPromise;
    await Promise.resolve();

    expect(reachedSharedCleanup).toBe(true);
    expect(events.at(-1)).toBe("shared-cleanup");
    expect(result.startedTransfers).toBe(2);
    expect(
      result.outcomes.map((outcome) => ({
        peerId: outcome.peerId,
        status: outcome.status,
        phase: outcome.status === "failed" ? outcome.phase : undefined,
      })),
    ).toEqual([
      { peerId: "peer-1", status: "delivered", phase: undefined },
      { peerId: "peer-2", status: "failed", phase: "setup" },
      { peerId: "peer-3", status: "failed", phase: "transfer" },
    ]);
  });

  test("only pre-commit failure or explicit local cancellation removes sender history", () => {
    expect(shouldDeleteLocalMessageAfterFailure(false, false, false)).toBe(
      true,
    );
    expect(shouldDeleteLocalMessageAfterFailure(true, false, false)).toBe(
      false,
    );
    expect(shouldDeleteLocalMessageAfterFailure(false, true, false)).toBe(
      false,
    );
    expect(shouldDeleteLocalMessageAfterFailure(true, true, true)).toBe(true);
  });
});

describe("a re-bind that fails owes the transfer another resume attempt", () => {
  test("a gate rejected by a transport teardown is retryable", () => {
    // The transport a resume landed on can be REPLACED before its gate opens
    // (an unauthenticated transport gets at most one in-place re-bind), which
    // rejects the gate with the teardown error. The peer is coming back on the
    // replacement, so the transfer is owed another of its bounded attempts.
    expect(
      isResumableRebindFailure(
        new Error("Room/peer transport closed (room, peer)"),
      ),
    ).toBe(true);
  });

  test("a gate-wait timeout is terminal", () => {
    // Nothing replaced anything: the peer simply never opened a handshake
    // within the budget. Spending another attempt buys another full budget of
    // waiting on the same stale view, so this stays terminal — exactly as the
    // send's first gate wait already treats it.
    expect(
      isResumableRebindFailure(new Error(RATCHET_GATE_WAIT_TIMEOUT_MESSAGE)),
    ).toBe(false);
  });

  test("a cancelled transfer never resumes", () => {
    const controller = new AbortController();
    controller.abort();
    expect(
      isResumableRebindFailure(
        new Error("Room/peer transport closed (room, peer)"),
        controller.signal,
      ),
    ).toBe(false);
  });
});

describe("in-flight message cipher follows the cryptographic transport", () => {
  test("reopening a DataChannel on the same PC and generation reuses the message cipher", async () => {
    const epc = fakeConnection("bind-same-generation");
    epc.ratchetGateLease = claimRatchetGate("room", "bind-same-generation");
    const messageKey = new Uint8Array(32).fill(7);
    const original = {
      epc,
      lease: epc.ratchetGateLease,
      messageKey,
      header: header(1),
    };
    let gateCalls = 0;
    let stepCalls = 0;

    const rebound = await bindTransferCipherToConnection(
      original,
      epc,
      "room",
      {} as LibCrypto,
      async () => {
        gateCalls++;
      },
      async () => {
        stepCalls++;
        return {
          messageKey: new Uint8Array(32),
          header: header(2),
          pqContext: null,
        };
      },
    );

    expect(rebound).toBe(original);
    expect(messageKey.every((byte) => byte === 7)).toBe(true);
    expect(gateCalls).toBe(0);
    expect(stepCalls).toBe(0);
  });

  // An in-place re-bind keeps the RTCPeerConnection and replaces the gate: the
  // ratchet the transfer sealed with was wiped, so "same epc" no longer means
  // "same crypto generation". Re-deriving is mandatory, and the sender must
  // not push a frame before the replacement gate opens.
  test("the same PC on a replaced generation waits for the gate and re-derives", async () => {
    const epc = fakeConnection("bind-rebound");
    const openedUnder = claimRatchetGate("room", "bind-rebound");
    const oldKey = new Uint8Array(32).fill(9);
    const oldPqRootKey = new Uint8Array(32).fill(8);
    const newKey = new Uint8Array(32).fill(4);
    const newPqContext = {
      rootKey: new Uint8Array(32).fill(2),
    } as unknown as NonNullable<
      Awaited<ReturnType<BindTransferCipherToConnection>>["pqContext"]
    >;
    const events: string[] = [];

    epc.ratchetGateLease = resetRatchetGate(
      "room",
      "bind-rebound",
      new Error("Remote DTLS certificate changed"),
    );

    const rebound = await bindTransferCipherToConnection(
      {
        epc,
        lease: openedUnder,
        messageKey: oldKey,
        header: header(1),
        pqContext: {
          rootKey: oldPqRootKey,
        } as unknown as typeof newPqContext,
      },
      epc,
      "room",
      {} as LibCrypto,
      async (roomId, peerId) => {
        events.push(`gate:${roomId}:${peerId}`);
      },
      async () => {
        events.push("step");
        return {
          messageKey: newKey,
          header: header(2),
          pqContext: newPqContext,
        };
      },
    );

    expect(events).toEqual(["gate:room:bind-rebound", "step"]);
    expect(oldKey.every((byte) => byte === 0)).toBe(true);
    expect(oldPqRootKey.every((byte) => byte === 0)).toBe(true);
    expect(rebound.epc).toBe(epc);
    expect(rebound.lease).toBe(epc.ratchetGateLease);
    expect(rebound.messageKey).toBe(newKey);
    expect(rebound.pqContext).toBe(newPqContext);
  });

  test("replacement PC waits for its gate, ratchets once, and wipes the old key", async () => {
    const oldEpc = fakeConnection("peer");
    const replacement = fakeConnection("peer");
    // A replacement transport owns a new gate, and the re-bound cipher must
    // record it: the send loop carries this lease forward as the generation a
    // later channel close is judged against.
    replacement.ratchetGateLease = claimRatchetGate("room", "bind-replacement");
    const oldKey = new Uint8Array(32).fill(9);
    const newKey = new Uint8Array(32).fill(4);
    const events: string[] = [];

    const rebound = await bindTransferCipherToConnection(
      { epc: oldEpc, messageKey: oldKey, header: header(1) },
      replacement,
      "room",
      {} as LibCrypto,
      async (roomId, peerId) => {
        events.push(`gate:${roomId}:${peerId}`);
      },
      async (epc, roomId) => {
        events.push(`step:${roomId}:${String(epc === replacement)}`);
        return { messageKey: newKey, header: header(2), pqContext: null };
      },
    );

    expect(events).toEqual(["gate:room:peer", "step:room:true"]);
    expect(oldKey.every((byte) => byte === 0)).toBe(true);
    expect(rebound.epc).toBe(replacement);
    expect(rebound.lease).toBe(replacement.ratchetGateLease);
    expect(rebound.messageKey).toBe(newKey);
    expect(rebound.header.N).toBe(2);
  });

  test("replacement without an established ratchet fails without erasing the caller-owned key", async () => {
    const oldKey = new Uint8Array(32).fill(5);
    let stepCalled = false;

    await expect(
      bindTransferCipherToConnection(
        {
          epc: fakeConnection("peer"),
          messageKey: oldKey,
          header: header(1),
        },
        fakeConnection("peer", false),
        "room",
        {} as LibCrypto,
        async () => {},
        async () => {
          stepCalled = true;
          return {
            messageKey: new Uint8Array(32),
            header: header(2),
            pqContext: null,
          };
        },
      ),
    ).rejects.toThrow("replacement connection has no ratchet state");

    expect(stepCalled).toBe(false);
    expect(oldKey.every((byte) => byte === 5)).toBe(true);
  });

  test("replacement PC hands the transfer's abort signal to the gate waiter", async () => {
    // The default waiter is the bounded waitForRatchetGate; it needs the
    // transfer's signal so a cancel still wins over the wall-clock budget.
    const controller = new AbortController();
    let seenSignal: AbortSignal | undefined;

    const rebound = await bindTransferCipherToConnection(
      {
        epc: fakeConnection("peer"),
        messageKey: new Uint8Array(32).fill(3),
        header: header(1),
      },
      fakeConnection("peer"),
      "room",
      {} as LibCrypto,
      async (_roomId, _peerId, signal) => {
        seenSignal = signal;
      },
      async () => ({
        messageKey: new Uint8Array(32),
        header: header(2),
        pqContext: null,
      }),
      controller.signal,
    );

    expect(seenSignal).toBe(controller.signal);
    expect(rebound.header.N).toBe(2);
  });
});

describe("sender receipt-window flow control", () => {
  // These change their state without any wake-up, so the wait sees each
  // change at its own 5 ms re-check, as it did through the old 5 ms poll.
  const params = (over: Record<string, unknown>) => ({
    windowSize: 4,
    stallTimeoutMs: 200,
    fallbackMs: 5,
    subscribe: () => () => undefined,
    isOpen: () => true,
    inFlight: () => 0,
    ...over,
  });

  test("does not wait while in-flight is below the window", async () => {
    const start = Date.now();
    expect(await waitForReceiptWindow(params({ inFlight: () => 3 }))).toBe(
      "open",
    );
    expect(Date.now() - start).toBeLessThan(50);
  });

  test("waits until receipts shrink the in-flight below the window", async () => {
    let acked = 0;
    setTimeout(() => {
      acked = 3;
    }, 40);
    const start = Date.now();
    expect(
      await waitForReceiptWindow(params({ inFlight: () => 6 - acked })),
    ).toBe("open");
    const elapsed = Date.now() - start;
    expect(elapsed).toBeGreaterThanOrEqual(30);
    expect(elapsed).toBeLessThan(200);
  });

  test("unblocks after the stall timeout when no receipt progress occurs", async () => {
    const start = Date.now();
    expect(
      await waitForReceiptWindow(
        params({ inFlight: () => 10, stallTimeoutMs: 60 }),
      ),
    ).toBe("stalled");
    const elapsed = Date.now() - start;
    expect(elapsed).toBeGreaterThanOrEqual(55);
    expect(elapsed).toBeLessThan(500);
  });

  test("receipt progress that stays over the window keeps waiting, resetting the stall clock", async () => {
    let inFlight = 12;
    const timer = setInterval(() => {
      inFlight -= 1;
    }, 20);
    try {
      const start = Date.now();
      await waitForReceiptWindow(
        params({ inFlight: () => inFlight, stallTimeoutMs: 100 }),
      );
      // 12 → 3 takes ~180 ms of steady progress; a non-resetting stall clock
      // would have bailed at ~100 ms with in-flight still over the window.
      expect(inFlight).toBeLessThanOrEqual(4);
      expect(Date.now() - start).toBeGreaterThanOrEqual(120);
    } finally {
      clearInterval(timer);
    }
  });

  test("stops waiting once the channel is no longer open", async () => {
    let open = true;
    setTimeout(() => {
      open = false;
    }, 30);
    const start = Date.now();
    expect(
      await waitForReceiptWindow(
        params({ inFlight: () => 10, isOpen: () => open }),
      ),
    ).toBe("closed");
    const elapsed = Date.now() - start;
    expect(elapsed).toBeGreaterThanOrEqual(25);
    expect(elapsed).toBeLessThan(200);
  });

  test("an aborted transfer signal rejects the wait", async () => {
    const controller = new AbortController();
    setTimeout(() => {
      controller.abort(new Error("cancelled"));
    }, 30);
    await expect(
      waitForReceiptWindow(
        params({ inFlight: () => 10, signal: controller.signal }),
      ),
    ).rejects.toThrow();
  });
});

describe("scheduled send admission reads the cover runtime's liveness", () => {
  // A scheduled job is dequeued only at a cycle open, and CoverScheduler
  // refuses to open one while suspended or stopped. Enqueuing into either and
  // then awaiting the schedule-derived delivery bound burns the whole budget
  // for a job nothing was ever going to send -- 321 s on the shipped 5-minute
  // preset -- and sendScheduled fans out serially, so it stalls every later
  // peer in the room behind it.
  test("an edge with no cover runtime at all is not admitted", () => {
    expect(coverRuntimeAdmitsScheduledJobs(undefined)).toBe(false);
  });

  test("a suspended or stopped runtime is not admitted", () => {
    expect(coverRuntimeAdmitsScheduledJobs({ status: "suspended" })).toBe(
      false,
    );
    expect(coverRuntimeAdmitsScheduledJobs({ status: "stopped" })).toBe(false);
  });

  test("starting, active and degraded all still admit", () => {
    // C5 makes "degraded" the state a late or failed boundary lands in, and a
    // degraded scheduler still opens every subsequent cycle. Rejecting it here
    // would turn one browser stall into a room that can never send again --
    // the same outcome C5 fixed, moved one layer up.
    expect(coverRuntimeAdmitsScheduledJobs({ status: "degraded" })).toBe(true);
    expect(coverRuntimeAdmitsScheduledJobs({ status: "starting" })).toBe(true);
    expect(coverRuntimeAdmitsScheduledJobs({ status: "active" })).toBe(true);
  });
});

const scheduledPolicy = (): RoomPolicyV1 => ({
  ...DEFAULT_ROOM_POLICY_V1,
  coverMode: "scheduled",
  coverCadenceMs: 400,
  coverLanes: 2,
  coverFramesPerCell: 2,
  coverDurationEpochs: 1,
});

describe("sendScheduled's own admission guard (the real call site, not the predicate alone)", () => {
  test("a connected edge whose cover runtime cannot admit is skipped as cover-unavailable, distinctly from a dead peer", async () => {
    // The edge itself is "connected" -- waitForConnectedEdge admits it -- so a
    // "not-connected" outcome here would be a lie about the cause. What
    // actually blocks the job is this edge's own cover runtime (here: none
    // installed yet), which is local and typically transient, unlike a dead
    // peer.
    const epc = {
      ...fakeConnection("peer-cover-down"),
      roomId: "room",
      connectionState: "connected",
      coverRuntime: undefined,
    } as IRTCPeerConnection;

    let started = 0;
    const result = await sendScheduled(
      "room",
      "chat",
      scheduledPolicy(),
      [{ peerId: "peer-cover-down", epc }],
      new OutboundMessage({
        transferId: "transfer-id",
        hashHex: "hash-hex",
        merkleRoot: new Uint8Array(64),
        totalChunks: 1,
        chunkHashes: new Uint8Array(64),
        merkleModule: {} as unknown as LibCrypto,
      }),
      {} as unknown as LibCrypto,
      undefined,
      () => {
        started += 1;
      },
    );

    expect(result.startedTransfers).toBe(0);
    expect(started).toBe(0);
    expect(result.outcomes).toEqual([
      {
        peerId: "peer-cover-down",
        status: "skipped",
        reason: "cover-unavailable",
      },
    ]);
  });
});
