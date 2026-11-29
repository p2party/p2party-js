import { describe, expect, test } from "bun:test";
import {
  IMMEDIATE_RESUME_PROTOCOL,
  acceptImmediateDisposition,
  bindImmediateDisposition,
  forgiveUndrainedImmediateFrames,
  hasImmediateRemoteCancel,
  noteImmediateFrameSent,
  peerSupportsImmediateResume,
  sendImmediateCancel,
  sendImmediateResumeCapability,
  undrainedImmediateFrames,
  waitForImmediateResumeEcho,
} from "../../src/handlers/immediateDisposition";
import {
  createReceiptProcessingQueue,
  enqueueReceipt,
} from "../../src/handlers/handleMessageQueueing";
import type { IRTCDataChannel } from "../../src/api/webrtc/interfaces";

const root = new Uint8Array(64).fill(37);
function endpoint(incoming: boolean, protocol = IMMEDIATE_RESUME_PROTOCOL) {
  let authenticated = true;
  const sent: Uint8Array[] = [];
  const channel = {
    protocol,
    readyState: "open",
    bufferedAmount: 0,
    send: (bytes: ArrayBuffer) => sent.push(new Uint8Array(bytes)),
  } as unknown as IRTCDataChannel;
  bindImmediateDisposition(channel, root, incoming, () => authenticated);
  return {
    channel,
    sent,
    authenticate: (value: boolean) => {
      authenticated = value;
    },
  };
}

describe("immediate transfer pause and explicit cancellation", () => {
  test("the opener waits for the receiver capability before it may pause", () => {
    const sender = endpoint(false);
    const receiver = endpoint(true);
    expect(peerSupportsImmediateResume(sender.channel)).toBe(false);
    expect(peerSupportsImmediateResume(receiver.channel)).toBe(true);
    sendImmediateResumeCapability(receiver.channel, 0);
    expect(acceptImmediateDisposition(sender.channel, receiver.sent[0])).toBe(
      "capability",
    );
    expect(peerSupportsImmediateResume(sender.channel)).toBe(true);
    expect(hasImmediateRemoteCancel(sender.channel)).toBe(false);
  });

  test("raw channels neither advertise nor consume the disposition protocol", async () => {
    const old = endpoint(true, "raw");
    const current = endpoint(true);
    sendImmediateResumeCapability(old.channel, 0);
    await sendImmediateCancel(old.channel);
    await sendImmediateCancel(current.channel);
    expect(old.sent).toHaveLength(0);
    expect(
      acceptImmediateDisposition(old.channel, current.sent[0]),
    ).toBeUndefined();
    expect(peerSupportsImmediateResume(old.channel)).toBe(false);
  });

  test("explicit CANCEL is idempotent and scoped to the concrete channel", async () => {
    const sender = endpoint(false);
    const receiver = endpoint(true);
    const anotherRecipient = endpoint(false);
    await sendImmediateCancel(receiver.channel);
    await sendImmediateCancel(receiver.channel);
    expect(receiver.sent).toHaveLength(1);
    expect(acceptImmediateDisposition(sender.channel, receiver.sent[0])).toBe(
      "cancel",
    );
    expect(
      acceptImmediateDisposition(sender.channel, receiver.sent[0]),
    ).toBeUndefined();
    expect(hasImmediateRemoteCancel(sender.channel)).toBe(true);
    expect(hasImmediateRemoteCancel(anotherRecipient.channel)).toBe(false);
  });

  test("pre-authentication and replaced transport gates cannot send or accept controls", async () => {
    const sender = endpoint(false);
    const receiver = endpoint(true);
    await sendImmediateCancel(receiver.channel);
    sender.authenticate(false);
    expect(
      acceptImmediateDisposition(sender.channel, receiver.sent[0]),
    ).toBeUndefined();
    await sendImmediateCancel(sender.channel);
    sendImmediateResumeCapability(sender.channel, 0);
    expect(sender.sent).toHaveLength(0);
    expect(hasImmediateRemoteCancel(sender.channel)).toBe(false);
  });

  test("cross-root, unknown subtype, wrong tag and noncanonical geometry are ignored", async () => {
    const sender = endpoint(false);
    const receiver = endpoint(true);
    await sendImmediateCancel(receiver.channel);
    for (const index of [0, 1, 2, 65]) {
      const forged = receiver.sent[0].slice();
      forged[index] ^= 255;
      expect(
        acceptImmediateDisposition(sender.channel, forged),
      ).toBeUndefined();
    }
    expect(
      acceptImmediateDisposition(sender.channel, receiver.sent[0].subarray(1)),
    ).toBeUndefined();
    expect(
      acceptImmediateDisposition(sender.channel, new Uint8Array(67)),
    ).toBeUndefined();
    expect(hasImmediateRemoteCancel(sender.channel)).toBe(false);
  });

  test("a send failure cannot prevent local cancellation cleanup", async () => {
    const receiver = endpoint(true);
    receiver.channel.send = () => {
      throw new Error("transport closed");
    };
    await expect(
      sendImmediateCancel(receiver.channel),
    ).resolves.toBeUndefined();
  });

  test("CANCEL drains before its caller is allowed to close the channel", async () => {
    const receiver = endpoint(true);
    Object.defineProperty(receiver.channel, "bufferedAmount", {
      configurable: true,
      value: 66,
    });
    let finished = false;
    const pending = sendImmediateCancel(receiver.channel).then(() => {
      finished = true;
    });
    await Promise.resolve();
    expect(receiver.sent).toHaveLength(1);
    expect(finished).toBe(false);
    Object.defineProperty(receiver.channel, "bufferedAmount", { value: 0 });
    await pending;
    expect(finished).toBe(true);
  });
});

describe("a resuming sender waits for the receiver's echo", () => {
  // Review of item 1, point 5: the receiver echoes after its have-set replay,
  // so a resumed pass that waits for the echo starts knowing what it holds.
  test("the wait ends when the echo arrives", async () => {
    const sender = endpoint(false);
    const receiver = endpoint(true);
    let ended: boolean | undefined;
    const waiting = waitForImmediateResumeEcho(sender.channel, 60_000).then(
      (echoed) => {
        ended = echoed;
      },
    );
    await Promise.resolve();
    expect(ended).toBeUndefined();
    sendImmediateResumeCapability(receiver.channel, 0);
    acceptImmediateDisposition(sender.channel, receiver.sent[0]);
    await waiting;
    expect(ended).toBe(true);
    // Once echoed, a later wait on the channel does not wait.
    expect(await waitForImmediateResumeEcho(sender.channel, 60_000)).toBe(true);
  });

  test("the wait ends at its bound without an echo, and at once on a raw channel", async () => {
    const sender = endpoint(false);
    const started = Date.now();
    expect(await waitForImmediateResumeEcho(sender.channel, 30)).toBe(false);
    expect(Date.now() - started).toBeGreaterThanOrEqual(25);
    const raw = endpoint(false, "raw");
    expect(await waitForImmediateResumeEcho(raw.channel, 60_000)).toBe(false);
  });

  test("an aborted transfer stops waiting", async () => {
    const sender = endpoint(false);
    const controller = new AbortController();
    const waiting = waitForImmediateResumeEcho(
      sender.channel,
      60_000,
      controller.signal,
    );
    controller.abort();
    expect(await waiting).toBe(false);
  });
});

describe("the echo counts the replayed receipts (item 1, fix round 2, F4)", () => {
  // The sending end of a channel bound with its receipt queue, as
  // handleOpenChannel binds it, and a receipt handler the test lets finish.
  const counted = () => {
    let authenticated = true;
    const channel = {
      protocol: IMMEDIATE_RESUME_PROTOCOL,
      readyState: "open",
      bufferedAmount: 0,
      send: () => undefined,
    } as unknown as IRTCDataChannel;
    const queue = createReceiptProcessingQueue("room-echo", "peer-echo");
    bindImmediateDisposition(channel, root, false, () => authenticated, queue);
    let release!: () => void;
    const handled = new Promise<void>((resolve) => {
      release = resolve;
    });
    const receive = (fill: number) =>
      enqueueReceipt(new Uint8Array(64).fill(fill), queue, () => handled);
    return {
      channel,
      queue,
      receive,
      release,
      authenticate: (value: boolean) => {
        authenticated = value;
      },
    };
  };
  const echo = (replayed: number): Uint8Array => {
    const receiver = endpoint(true);
    sendImmediateResumeCapability(receiver.channel, replayed);
    return receiver.sent[0];
  };
  const settledLater = async (
    waiting: Promise<boolean>,
  ): Promise<boolean | undefined> => {
    let ended: boolean | undefined;
    void waiting.then((value) => {
      ended = value;
    });
    for (let turn = 0; turn < 20; turn++) await Promise.resolve();
    return ended;
  };

  test("the echo is 70 bytes and ends with the count, big endian", () => {
    const frame = echo(0x01020304);
    expect(frame).toHaveLength(70);
    expect([...frame.subarray(66)]).toEqual([1, 2, 3, 4]);
  });

  test("the echo before its receipts: the wait ends once all of them are handled", async () => {
    const sender = counted();
    const waiting = waitForImmediateResumeEcho(sender.channel, 60_000);
    expect(acceptImmediateDisposition(sender.channel, echo(3))).toBe(
      "capability",
    );
    expect(await settledLater(waiting)).toBeUndefined();
    sender.receive(1);
    sender.receive(2);
    expect(await settledLater(waiting)).toBeUndefined();
    sender.receive(3);
    // All three are in, none handled yet.
    expect(await settledLater(waiting)).toBeUndefined();
    sender.release();
    expect(await waiting).toBe(true);
  });

  test("the receipts before the echo, still unhandled: the wait ends once they are", async () => {
    const sender = counted();
    sender.receive(1);
    sender.receive(2);
    const waiting = waitForImmediateResumeEcho(sender.channel, 60_000);
    acceptImmediateDisposition(sender.channel, echo(2));
    expect(await settledLater(waiting)).toBeUndefined();
    sender.release();
    expect(await waiting).toBe(true);
  });

  test("a duplicate of a receipt in flight counts once its twin is handled", async () => {
    const sender = counted();
    acceptImmediateDisposition(sender.channel, echo(2));
    const waiting = waitForImmediateResumeEcho(sender.channel, 60_000);
    sender.receive(7);
    sender.receive(7);
    expect(await settledLater(waiting)).toBeUndefined();
    sender.release();
    expect(await waiting).toBe(true);
  });

  test("an echo without the count, or a second echo, changes nothing", async () => {
    const sender = counted();
    const short = echo(0).subarray(0, 66);
    expect(acceptImmediateDisposition(sender.channel, short)).toBeUndefined();
    expect(peerSupportsImmediateResume(sender.channel)).toBe(false);
    expect(acceptImmediateDisposition(sender.channel, echo(1))).toBe(
      "capability",
    );
    // A second echo cannot lower the count to what has arrived.
    expect(acceptImmediateDisposition(sender.channel, echo(0))).toBeUndefined();
    expect(await waitForImmediateResumeEcho(sender.channel, 30)).toBe(false);
  });

  test("undrained cells: every cell until the echo, then those receipts beyond the replayed ones do not answer", async () => {
    const sender = counted();
    for (let cell = 0; cell < 5; cell++) noteImmediateFrameSent(sender.channel);
    sender.receive(1);
    sender.receive(2);
    // Before the echo any receipt may be a replayed one.
    expect(undrainedImmediateFrames(sender.channel)).toBe(5);
    acceptImmediateDisposition(sender.channel, echo(1));
    // One of the two receipts was replayed; the other answers a cell.
    expect(undrainedImmediateFrames(sender.channel)).toBe(4);
    // A whole window unanswered for an interval is written off.
    forgiveUndrainedImmediateFrames(sender.channel);
    expect(undrainedImmediateFrames(sender.channel)).toBe(0);
    noteImmediateFrameSent(sender.channel);
    expect(undrainedImmediateFrames(sender.channel)).toBe(1);
    // The receiving end, and a raw channel, cannot tell.
    expect(undrainedImmediateFrames(endpoint(true).channel)).toBeUndefined();
    expect(
      undrainedImmediateFrames(endpoint(false, "raw").channel),
    ).toBeUndefined();
    sender.release();
  });
});

describe("a cancel the sender makes while disconnected", () => {
  // Review of item 1, point 6, asked as a question: does it reach the
  // receiver at the next connection? It does not. The CANCEL goes only on the
  // transfer's open channel; cancelMessage also drops the pending send from
  // the outbox, so no resume reopens the channel to carry it, and nothing
  // records it for later. The receiver's partial stays until it expires or
  // is displaced (RECEIVE_DISPLACEMENT_IDLE_MS).
  test("nothing is sent on the closed channel, and a new channel carries nothing", async () => {
    const sender = endpoint(false);
    (sender.channel as { readyState: string }).readyState = "closed";
    await sendImmediateCancel(sender.channel);
    expect(sender.sent).toEqual([]);
    // The next connection's channel for the same root starts clean.
    const next = endpoint(false);
    expect(next.sent).toEqual([]);
    expect(hasImmediateRemoteCancel(next.channel)).toBe(false);
  });
});
