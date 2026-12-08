import { afterEach, expect, setSystemTime, test } from "bun:test";
import { RoomCalls } from "../src/roomCalls";
import { CallPlayback } from "../src/roomCallMedia";
import { rollingBytes } from "../src/rollingGroupKeys";
import { deferred } from "../src/volunteerChannels";
import { member } from "./support/rollingGroup";
import { contentKey } from "./support/roomTesting";
import "./support/environment";

const restore: (() => void)[] = [];
function property(obj: object, key: string, value: unknown) {
  const before = Object.getOwnPropertyDescriptor(obj, key);
  Object.defineProperty(obj, key, { configurable: true, value });
  restore.push(() => {
    if (before) Object.defineProperty(obj, key, before);
    else Reflect.deleteProperty(obj, key);
  });
}
function browser(
  capture: (request: MediaStreamConstraints) => Promise<MediaStream>,
) {
  for (const name of ["MediaRecorder", "MediaSource"])
    property(globalThis, name, { isTypeSupported: () => true });
  property(navigator, "mediaDevices", { getUserMedia: capture });
}
function device(kind: "audio" | "video") {
  const track = Object.assign(new EventTarget(), {
    kind,
    readyState: "live",
    stop() {
      this.readyState = "ended";
    },
  });
  return {
    track,
    stream: { getTracks: () => [track] } as unknown as MediaStream,
  };
}
const room = () =>
  new RoomCalls({
    groupId: "local",
    signer: { identity: "me", sign: async () => "" },
    envelopes: () => undefined,
    send: () => Promise.reject(Error("offline")),
  });
afterEach(() => {
  setSystemTime();
  while (restore.length) restore.pop()!();
});

test("self-view reuses the camera and reports microphone capture independently", async () => {
  const camera = device("video");
  const microphone = device("audio");
  let captures = 0;
  browser(async (request) => {
    captures++;
    return request.video ? camera.stream : microphone.stream;
  });
  const calls = room();
  try {
    expect(calls.cameraPreview).toBeUndefined();
    await calls.setEnabled("video", true);
    expect(calls.cameraPreview).toBe(camera.stream.getTracks()[0]);
    expect(calls.snapshot().audio).toBe(false);
    await calls.setEnabled("audio", true);
    expect(calls.snapshot().audio).toBe(true);
    expect(calls.cameraPreview).toBe(camera.stream.getTracks()[0]);
    await calls.setEnabled("video", false);
    expect(calls.cameraPreview).toBeUndefined();
    expect(camera.track.readyState).toBe("ended");
    expect(calls.snapshot().audio).toBe(true);
    await calls.setEnabled("audio", false);
    expect(calls.snapshot().audio).toBe(false);
    expect(captures).toBe(2);
  } finally {
    calls.close();
  }
});

test("personal playback settings survive room overrides, late joins and reconnect without enabling any call", () => {
  let captures = 0,
    signals = 0;
  browser(async () => {
    captures++;
    return device("audio").stream;
  });
  const calls = new RoomCalls({
    groupId: "local",
    signer: { identity: "me", sign: async () => "" },
    envelopes: () => undefined,
    send: async () => {
      signals++;
    },
  });
  try {
    calls.peers(["Ana", "Sam"]);
    calls.setReceiving("audio", false, "Ana");
    calls.setReceiving("video", false, "Sam");
    for (const kind of ["audio", "video"] as const) {
      calls.setReceiving(kind, false);
      expect(calls.receiving(kind, "new arrival")).toBe(false);
    }
    calls.peers([]);
    calls.peers(["Ana", "Sam", "new arrival"]);
    calls.setReceiving("audio", true);
    expect(calls.receiving("audio", "Ana")).toBe(false);
    expect(calls.receiving("audio", "Sam")).toBe(true);
    expect(calls.receiving("audio", "new arrival")).toBe(true);
    expect(calls.receiving("video", "Ana")).toBe(false);
    calls.setReceiving("video", true);
    expect(calls.receiving("video", "Ana")).toBe(true);
    expect(calls.receiving("video", "Sam")).toBe(false);
    calls.setReceiving("audio", true, "Ana");
    expect(calls.receiving("audio", "Ana")).toBe(true);
    expect(calls.snapshot()).toEqual({
      audio: false,
      video: false,
      pending: [],
      offers: [],
      playingFor: { audio: 0, video: 0 },
      sendingTo: { audio: 0, video: 0 },
      streams: [],
    });
    expect({ captures, signals }).toEqual({ captures: 0, signals: 0 });
  } finally {
    calls.close();
  }
});

test("joining and returning never acquire capture devices, and a late permission result after leaving is stopped", async () => {
  const requests: MediaStreamConstraints[] = [];
  const granted = deferred<MediaStream>();
  browser(async (r) => {
    requests.push(r);
    return granted.promise;
  });
  const calls = room();
  calls.peers(["another member"]);
  calls.peers([]);
  expect(requests.length).toBe(0);
  const opening = calls.setEnabled("audio", true);
  expect(requests).toEqual([{ audio: true }]);
  expect(calls.snapshot().pending).toEqual(["audio"]);
  calls.close();
  const mic = device("audio");
  granted.resolve(mic.stream);
  await opening;
  expect(mic.track.readyState).toBe("ended");
  expect(calls.snapshot()).toEqual({
    audio: false,
    video: false,
    pending: [],
    offers: [],
    playingFor: { audio: 0, video: 0 },
    sendingTo: { audio: 0, video: 0 },
    streams: [],
  });
});
test("a rejected camera leaves voice on, and an ended microphone stops the voice subscription", async () => {
  const mic = device("audio");
  browser(async (req) => {
    if (req.video) throw new DOMException("Denied", "NotAllowedError");
    return mic.stream;
  });
  const calls = room();
  try {
    await calls.setEnabled("audio", true);
    expect(calls.snapshot().audio).toBe(true);
    await expect(calls.setEnabled("video", true)).rejects.toThrow("Denied");
    expect(calls.snapshot()).toEqual({
      audio: true,
      video: false,
      pending: [],
      offers: [],
      playingFor: { audio: 0, video: 0 },
      sendingTo: { audio: 0, video: 0 },
      streams: [],
    });
    mic.track.dispatchEvent(new Event("ended"));
    expect(calls.snapshot().audio).toBe(false);
    expect(mic.track.readyState).toBe("ended");
  } finally {
    calls.close();
  }
});

test("an inactive member stays silent on incoming calls, membership changes and reconnect", async () => {
  let opened = 0,
    sent = 0,
    captures = 0;
  browser(async () => {
    captures++;
    throw Error("Unexpected capture");
  });
  const calls = new RoomCalls({
    groupId: "test-room",
    signer: { identity: "listener", sign: async () => "" },
    envelopes: () => {
      opened++;
      return undefined;
    },
    send: async () => {
      sent++;
    },
  });
  const incoming = {
    to: "ab".repeat(64),
    envelope: "ca".repeat(64),
    capsule: Uint8Array.of(1),
    body: Uint8Array.of(2),
  };
  try {
    for (const members of [["caller"], [], ["caller", "late member"]]) {
      calls.peers(members);
      calls.setPlaying("caller", "video", true, "blob:unrelated");
      await calls.receive("caller", 0, incoming);
      await calls.receive("caller", 1, incoming);
    }
    expect({ captures, opened, sent }).toEqual({
      captures: 0,
      opened: 2,
      sent: 0,
    });
    expect(calls.snapshot().streams).toEqual([]);
  } finally {
    calls.close();
  }
});

const videoMime = "video/webm;codecs=vp8";
const ACK = 0,
  START = 2,
  FRAGMENT = 3,
  RESTART = 4,
  ACK_PAUSED = 5,
  PLAYING = 6,
  NOT_PLAYING = 7;

async function envelope() {
  const id = crypto.getRandomValues(new Uint8Array(64));
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  return {
    id: id.toHex(),
    writer: contentKey(key, id),
    reader: contentKey(key, id),
  };
}

// The sender runs its real offer, encoder, transport and authenticated receive paths.
// Each simulated receiver signs its offer and holds distinct keys in both directions.
async function countedCall(
  names: string[],
  kind: "audio" | "video" = "video",
  levelsFor: readonly string[] = [],
) {
  const owner = await member("Sender");
  const peers = await Promise.all(
    names.map(async (name) => ({
      member: await member(name),
      outgoing: await envelope(),
      incoming: await envelope(),
      offered: deferred<void>(),
      startSent: deferred<number>(),
      startAttempt: deferred<void>(),
      startGate: undefined as ReturnType<typeof deferred<void>> | undefined,
      rejectStart: false,
      sentFragments: 0,
      lastStart: new Uint8Array(),
      fragment: deferred<Uint8Array>(),
      nextIndex: 1,
    })),
  );
  type Peer = (typeof peers)[number];
  const byId = (id: string) =>
    peers.find((p) => p.member.signer.identity === id)!;
  class Recorder {
    static isTypeSupported = () => true;
    static current: Recorder;
    ondataavailable: ((event: { data: Blob }) => void) | null = null;
    start() {
      Recorder.current = this;
    }
    stop() {}
    emit() {
      this.ondataavailable?.({ data: new Blob([Uint8Array.of(10)]) });
    }
  }
  browser(async () => device(kind).stream);
  property(globalThis, "MediaRecorder", Recorder);
  property(globalThis, "MediaStream", class {});
  let tick!: () => void;
  const interval = globalThis.setInterval;
  property(globalThis, "setInterval", (callback: () => void, ms: number) => {
    tick = callback;
    return interval(callback, ms);
  });
  const calls = new RoomCalls({
    groupId: "counted-room",
    signer: owner.signer,
    envelopes: async () => ({
      async sealFor(id) {
        const { outgoing } = byId(id);
        return {
          key: outgoing.writer,
          envelope: outgoing.id,
          digest: id,
          capsule: Uint8Array.of(1),
        };
      },
      async openKey(id, envelopeId) {
        const { incoming } = byId(id);
        return incoming.id === envelopeId ? incoming.reader : "unknown";
      },
    }),
    async send(id, index, part) {
      const p = byId(id);
      if (index === 0) {
        p.offered.resolve();
        return;
      }
      const plain = await p.outgoing.reader.open(index, part.body);
      if (plain[0] === FRAGMENT || plain[0] === 9) {
        p.sentFragments++;
        p.fragment.resolve(plain);
      }
      if (plain[0] !== START && plain[0] !== 8) return;
      p.lastStart = Uint8Array.from(plain);
      p.startAttempt.resolve();
      if (p.startGate) await p.startGate.promise;
      if (p.rejectStart) throw Error("Call route closed");
      p.startSent.resolve(index);
    },
  });
  restore.push(() => calls.close());
  calls.peers(peers.map((p) => p.member.signer.identity));
  await calls.setEnabled(kind, true);
  for (const p of peers) {
    await p.offered.promise;
    const time = Date.now(),
      mimes = [kind === "video" ? videoMime : "audio/webm;codecs=opus"],
      from = p.member.signer.identity;
    if (levelsFor.includes(p.member.card.name))
      mimes.push("p2party/voice-level-v1");
    const signature = await p.member.signer.sign(
      rollingBytes("one-room/live-call/v1", [
        "counted-room",
        from,
        owner.signer.identity,
        p.incoming.id,
        kind,
        time,
        mimes,
      ]),
    );
    await calls.receive(from, 0, {
      to: owner.signer.identity,
      envelope: p.incoming.id,
      capsule: Uint8Array.of(1),
      body: await p.incoming.writer.seal(
        0,
        new TextEncoder().encode(
          JSON.stringify([kind, time, mimes, signature]),
        ),
      ),
    });
  }
  async function send(
    p: Peer,
    tag: number,
    data = new Uint8Array(),
    author = p.member.signer.identity,
  ) {
    const index = p.nextIndex++;
    const bytes = new Uint8Array(1 + data.length);
    bytes[0] = tag;
    bytes.set(data, 1);
    await calls.receive(author, index, {
      to: owner.signer.identity,
      envelope: p.incoming.id,
      capsule: new Uint8Array(),
      body: await p.incoming.writer.seal(index, bytes),
    });
  }
  const subscribe = (p: Peer, on = true) =>
    send(p, on ? ACK : ACK_PAUSED, Uint8Array.fromHex(p.outgoing.id));
  const report = (
    p: Peer,
    index: number,
    options: { on?: boolean; stream?: string; author?: string } = {},
  ) => {
    const bytes = new Uint8Array(66);
    bytes.set(Uint8Array.fromHex(options.stream ?? p.outgoing.id));
    new DataView(bytes.buffer).setUint16(64, index);
    return send(
      p,
      options.on === false ? NOT_PLAYING : PLAYING,
      bytes,
      options.author,
    );
  };
  async function start(p: Peer) {
    p.startSent = deferred<number>();
    Recorder.current.emit();
    const index = await p.startSent.promise;
    // The local send continuation commits the stream only once host.send resolves.
    await Promise.resolve();
    return index;
  }
  const counts = () => {
    const { sendingTo, playingFor } = calls.snapshot();
    expect([sendingTo.audio, playingFor.audio]).toEqual([0, 0]);
    return [sendingTo.video, playingFor.video];
  };
  return {
    calls,
    peers,
    send,
    subscribe,
    report,
    start,
    emit: () => Recorder.current.emit(),
    tick: () => tick(),
    counts,
  };
}

test("only the reporting subscriber and its successfully sent current START count toward playback", async () => {
  const h = await countedCall(["First", "Second"]);
  const [first, second] = h.peers;
  await h.report(first, 1);
  await h.subscribe(first);
  await h.report(first, 1);
  expect(h.counts()).toEqual([0, 0]);
  const start = await h.start(first);
  expect(h.counts()).toEqual([1, 0]);
  await h.report(first, start, { author: second.member.signer.identity });
  await h.report(second, start, { stream: first.outgoing.id });
  expect(h.counts()).toEqual([1, 0]);
  await h.report(first, start);
  expect(h.counts()).toEqual([1, 1]);
  await h.subscribe(second);
  const next = await h.start(second);
  await h.report(second, next, { stream: first.outgoing.id });
  expect(h.counts()).toEqual([2, 1]);
  await h.report(second, next);
  expect(h.counts()).toEqual([2, 2]);
  await h.report(second, next, { on: false });
  expect(h.counts()).toEqual([2, 1]);
  await h.send(first, RESTART);
  const replacement = await h.start(first);
  expect(h.counts()).toEqual([2, 0]);
  await h.report(first, start);
  expect(h.counts()).toEqual([2, 0]);
  await h.report(first, replacement);
  await h.report(first, start, { on: false });
  expect(h.counts()).toEqual([2, 1]);
  await h.subscribe(first, false);
  await h.report(first, replacement);
  expect(h.counts()).toEqual([1, 0]);
  await h.report(second, next);
  h.calls.peers([first.member.signer.identity]);
  await h.report(second, next);
  expect(h.counts()).toEqual([0, 0]);
  await h.subscribe(first);
  const resumed = await h.start(first);
  await h.report(first, replacement);
  expect(h.counts()).toEqual([1, 0]);
  await h.report(first, resumed);
  await h.calls.setEnabled("video", false);
  await h.report(first, resumed);
  expect(h.counts()).toEqual([0, 0]);
});

test("a pending or undeliverable first START never becomes a counting stream", async () => {
  const h = await countedCall(["Listener"]);
  const [p] = h.peers;
  await h.subscribe(p);
  p.startGate = deferred<void>();
  p.rejectStart = true;
  h.emit();
  await p.startAttempt.promise;
  expect(h.counts()).toEqual([0, 0]);
  p.startGate.resolve();
  await Bun.sleep(0);
  expect(h.counts()).toEqual([0, 0]);
});

test("a START in flight across pause and resubscription cannot count for the new subscription", async () => {
  const h = await countedCall(["Listener"]);
  const [p] = h.peers;
  await h.subscribe(p);
  p.startGate = deferred<void>();
  const pending = h.start(p);
  await p.startAttempt.promise;
  await h.subscribe(p, false);
  await h.subscribe(p);
  p.startGate.resolve();
  const retired = await pending;
  await h.report(p, retired);
  expect(h.counts()).toEqual([0, 0]);
  const current = await h.start(p);
  await h.report(p, current);
  expect(h.counts()).toEqual([1, 1]);
});

test("a retired encoder cannot deliver a fragment that finished sealing after resubscription", async () => {
  const h = await countedCall(["Listener"]);
  const [p] = h.peers;
  await h.subscribe(p);
  const first = await h.start(p);
  await h.report(p, first);
  const sealed = deferred<void>(),
    release = deferred<void>();
  const seal = p.outgoing.writer.seal;
  p.outgoing.writer.seal = async (index, plain) => {
    const body = await seal(index, plain);
    if (plain[0] === FRAGMENT) {
      sealed.resolve();
      await release.promise;
    }
    return body;
  };
  h.emit();
  await sealed.promise;
  await h.subscribe(p, false);
  await h.subscribe(p);
  release.resolve();
  const next = await h.start(p);
  expect(p.sentFragments).toBe(0);
  await h.report(p, next);
  expect(h.counts()).toEqual([1, 1]);
});

test("playback reports expire on the call timer and a valid new report restores only that listener", async () => {
  const h = await countedCall(["Listener"]);
  const [p] = h.peers;
  await h.subscribe(p);
  const index = await h.start(p);
  const now = Date.now();
  setSystemTime(now);
  await h.report(p, index);
  expect(h.counts()).toEqual([1, 1]);
  setSystemTime(now + 12_001);
  h.tick();
  expect(h.counts()).toEqual([1, 0]);
  await h.report(p, index);
  expect(h.counts()).toEqual([1, 1]);
  // Another UI update can expose expiry just before the periodic cleanup runs.
  setSystemTime(now + 24_002);
  h.calls.setReceiving("audio", false);
  expect(h.counts()).toEqual([1, 0]);
  await h.report(p, index);
  expect(h.counts()).toEqual([1, 1]);
});

test("microphone levels use the existing track, stay inside a capable subscriber’s sealed audio and stop on voice off", async () => {
  let amplitude = 0.1,
    contexts = 0,
    closed = 0,
    attached = 0,
    disconnected = 0;
  let scratch: Float32Array | undefined;
  class MeterContext {
    state = "running";
    constructor() {
      contexts++;
    }
    async resume() {}
    createAnalyser() {
      return {
        fftSize: 0,
        getFloatTimeDomainData(samples: Float32Array) {
          scratch = samples;
          samples.fill(amplitude);
        },
        disconnect() {
          disconnected++;
        },
      };
    }
    createMediaStreamSource() {
      attached++;
      return {
        connect() {},
        disconnect() {
          disconnected++;
        },
      };
    }
    async close() {
      closed++;
      this.state = "closed";
    }
  }
  property(globalThis, "AudioContext", MeterContext);
  const h = await countedCall(["Capable", "Legacy"], "audio", ["Capable"]);
  const [capable, legacy] = h.peers;
  expect([contexts, attached]).toEqual([1, 1]);
  expect(h.calls.voiceLevel()).toBeCloseTo(40 / 54, 3);
  expect(scratch?.every((sample) => sample === 0)).toBe(true);
  await h.subscribe(capable);
  await h.start(capable);
  expect([...capable.lastStart]).toEqual([8, Math.round((255 * 40) / 54), 10]);
  amplitude = 0;
  h.emit();
  expect([...(await capable.fragment.promise)]).toEqual([9, 0, 10]);
  await h.subscribe(legacy);
  await h.start(legacy);
  expect([...legacy.lastStart]).toEqual([START, 10]);
  h.emit();
  expect([...(await legacy.fragment.promise)]).toEqual([FRAGMENT, 10]);
  expect(contexts).toBe(1);
  await h.calls.setEnabled("audio", false);
  expect(h.calls.voiceLevel()).toBeUndefined();
  expect([closed, disconnected]).toEqual([1, 2]);
  h.calls.close();
  expect(closed).toBe(1);
});

test("authenticated voice levels reach the current audible peer player and leave its encoded audio unchanged", async () => {
  const h = await countedCall(["Capable", "Legacy"], "audio", ["Capable"]);
  const [capable, legacy] = h.peers;
  const id = capable.member.signer.identity;
  await h.subscribe(capable);
  await h.subscribe(legacy);
  property(
    globalThis,
    "MediaSource",
    class extends EventTarget {
      static isTypeSupported() {
        return true;
      }
    },
  );
  property(URL, "createObjectURL", () => "blob:voice-test");
  const received: { bytes: number[]; level?: number }[] = [];
  property(
    CallPlayback.prototype,
    "push",
    (bytes: Uint8Array, level?: number) => {
      received.push({ bytes: [...bytes], level });
    },
  );
  // The decoder's buffered-clock lookup is independently tested in roomCallMedia.test.
  property(CallPlayback.prototype, "voiceLevelAt", (time: number) =>
    time === 0.25 ? received.at(-1)?.level : undefined,
  );
  await h.send(legacy, 8, Uint8Array.of(153, 10));
  expect(h.calls.snapshot().streams).toHaveLength(0);
  await h.send(capable, 8, Uint8Array.of(153, 10));
  const [stream] = h.calls.snapshot().streams;
  expect(stream.peer).toBe(id);
  expect(received).toEqual([{ bytes: [10], level: 0.6 }]);
  expect(h.calls.voiceLevel(id, 0.25)).toBeUndefined();
  h.calls.setPlaying(id, "audio", true, stream.url);
  expect(h.calls.voiceLevel(id, 0.25)).toBe(0.6);
  expect(h.calls.voiceLevel(id, 0.5)).toBeUndefined();
  await h.send(capable, 9, Uint8Array.of(0, 20));
  expect(h.calls.voiceLevel(id, 0.25)).toBe(0);
  h.calls.setPlaying(id, "audio", false, stream.url);
  expect(h.calls.voiceLevel(id, 0.25)).toBeUndefined();
  h.calls.setReceiving("audio", false, id);
  await h.send(capable, 9, Uint8Array.of(255, 30));
  expect(received).toHaveLength(2);
  expect(h.calls.voiceLevel(id, 0.25)).toBeUndefined();
});
