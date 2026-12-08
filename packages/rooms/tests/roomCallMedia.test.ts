import { afterEach, beforeEach, expect, mock, spyOn, test } from "bun:test";
import { CallPlayback, MAX_LIVE_CHUNK } from "../src/roomCallMedia";

class BufferMock extends EventTarget {
  rangeStart = 0;
  rangeEnd = 0;
  get buffered() {
    return {
      length: Number(this.rangeEnd > this.rangeStart),
      start: () => this.rangeStart,
      end: () => this.rangeEnd,
    };
  }
  updating = false;
  appended: Uint8Array[] = [];
  removed: [number, number][] = [];
  remove(start: number, end: number) {
    this.updating = true;
    this.removed.push([start, end]);
  }
  appendBuffer(bytes: Uint8Array) {
    this.updating = true;
    this.appended.push(bytes);
  }
  finishAppend() {
    this.updating = false;
    this.dispatchEvent(new Event("updateend"));
  }
}
class SourceMock extends EventTarget {
  static current: SourceMock;
  static isTypeSupported() {
    return true;
  }
  readyState = "closed";
  buffer = new BufferMock();
  constructor() {
    super();
    SourceMock.current = this;
  }
  addSourceBuffer() {
    return this.buffer;
  }
  open() {
    this.readyState = "open";
    this.dispatchEvent(new Event("sourceopen"));
  }
}

const original = Object.getOwnPropertyDescriptor(globalThis, "MediaSource");
beforeEach(() => {
  Object.defineProperty(globalThis, "MediaSource", {
    configurable: true,
    value: SourceMock,
  });
  spyOn(URL, "createObjectURL").mockReturnValue("blob:room-call");
});
afterEach(() => {
  if (original) Object.defineProperty(globalThis, "MediaSource", original);
  else Reflect.deleteProperty(globalThis, "MediaSource");
  mock.restore();
});
function playback() {
  const failed = mock(() => {});
  const restart = mock(() => {});
  const player = new CallPlayback("audio/webm;codecs=opus", failed, restart);
  const source = SourceMock.current;
  return { player, source, buffer: source.buffer, failed, restart };
}

test("voice levels follow buffered media time through silence, unsupported fragments and closure", () => {
  const { player, source, buffer, failed } = playback();
  source.open();
  for (const [end, level] of [
    [0.2, 0],
    [0.4, 0.8],
    [0.6, undefined],
    [0.8, 0.3],
  ] as const) {
    player.push(Uint8Array.of(10), level);
    buffer.rangeEnd = end;
    buffer.finishAppend();
  }
  expect(
    [0.1, 0.3, 0.5, 0.7, 1].map((time) => player.voiceLevelAt(time)),
  ).toEqual([0, 0.8, undefined, 0.3, undefined]);
  player.close();
  expect(player.voiceLevelAt(0.3)).toBeUndefined();
  expect(failed).not.toHaveBeenCalled();
});

test("a late source keeps its original URL and at most 24 contiguous chunks, then requests one restart", () => {
  const { player, source, buffer, failed, restart } = playback();
  for (let i = 0; i < 100; i++) player.push(Uint8Array.of(i));
  expect(failed).not.toHaveBeenCalled();
  expect(restart).not.toHaveBeenCalled();
  expect(buffer.appended).toHaveLength(0);
  source.open();
  for (let i = 0; i < 23; i++) buffer.finishAppend();
  expect(restart).not.toHaveBeenCalled();
  buffer.finishAppend();
  player.push(Uint8Array.of(101));
  buffer.finishAppend();
  expect(buffer.appended.map((b) => b[0])).toEqual(
    Array.from({ length: 24 }, (_, i) => i),
  );
  expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
  expect(restart).toHaveBeenCalledTimes(1);
  expect(failed).not.toHaveBeenCalled();
  player.close();
});

test("unopened playback keeps at most two maximum chunks and discards every fragment following the gap", () => {
  const { player, source, buffer, restart, failed } = playback();
  const chunk = new Uint8Array(MAX_LIVE_CHUNK);
  player.push(chunk);
  player.push(chunk);
  player.push(chunk);
  player.push(Uint8Array.of(1));
  source.open();
  buffer.finishAppend();
  buffer.finishAppend();
  expect(buffer.appended.map((b) => b.length)).toEqual([
    MAX_LIVE_CHUNK,
    MAX_LIVE_CHUNK,
  ]);
  expect(restart).toHaveBeenCalledTimes(1);
  expect(failed).not.toHaveBeenCalled();
  player.close();
});

test("closing before sourceopen releases the URL and suppresses a pending restart", () => {
  const { player, source, buffer, restart, failed } = playback();
  const revoke = spyOn(URL, "revokeObjectURL");
  for (let i = 0; i < 100; i++) player.push(Uint8Array.of(i));
  player.close();
  source.open();
  player.close();
  expect(buffer.appended).toHaveLength(0);
  expect(revoke).toHaveBeenCalledTimes(1);
  expect(restart).not.toHaveBeenCalled();
  expect(failed).not.toHaveBeenCalled();
});

test("a late source without gaps continues live playback and reports decoder errors separately", () => {
  const { player, source, buffer, restart, failed } = playback();
  player.push(Uint8Array.of(1));
  source.open();
  buffer.finishAppend();
  player.push(Uint8Array.of(2));
  buffer.finishAppend();
  expect(buffer.appended.map((b) => b[0])).toEqual([1, 2]);
  buffer.dispatchEvent(new Event("error"));
  expect(failed).toHaveBeenCalledTimes(1);
  expect(restart).not.toHaveBeenCalled();
  player.close();
});

function attachedAt(playback: CallPlayback, time: number) {
  const element = {
    src: playback.url,
    currentTime: time,
    readyState: 3,
    seeking: false,
    paused: true,
  };
  playback.bindPlayer(element as HTMLMediaElement);
  return element;
}

test("a delayed live player seeks inside available media before the decoder evicts its former playhead", () => {
  const { player, source, buffer, restart } = playback();
  const el = attachedAt(player, 2.25);
  buffer.rangeEnd = 12.5;
  source.open();
  expect(el.currentTime).toBe(10.5);
  expect(el.paused).toBe(true);
  expect(buffer.removed).toEqual([[0, 7.5]]);
  expect(restart).not.toHaveBeenCalled();
  player.close();
});

test("a native removal that keeps the same buffered range gives the queued fragment its turn", () => {
  const { player, source, buffer, restart } = playback();
  const el = attachedAt(player, 6.25);
  buffer.rangeEnd = 10.5;
  source.open();
  expect(buffer.removed).toEqual([[0, 4.25]]);
  player.push(Uint8Array.of(9));
  buffer.finishAppend();
  expect(buffer.removed).toHaveLength(1);
  expect(buffer.appended.map((a) => a[0])).toEqual([9]);
  expect(el.currentTime).toBe(6.25);
  expect(restart).not.toHaveBeenCalled();
  player.close();
});

test("an unevictable buffer requests one fresh encoder boundary and drops subsequent fragments", () => {
  const { player, source, buffer, restart } = playback();
  buffer.rangeEnd = 20.5;
  source.open();
  player.push(Uint8Array.of(3));
  buffer.finishAppend();
  expect(restart).toHaveBeenCalledTimes(1);
  expect(buffer.appended).toHaveLength(0);
  player.close();
});

test("an old binding cannot detach a second player that took the same stream", () => {
  const { player, source, buffer } = playback();
  const previous = {
    src: player.url,
    currentTime: 0,
    readyState: 3,
    seeking: false,
  } as HTMLMediaElement;
  const unbind = player.bindPlayer(previous);
  const current = attachedAt(player, 3);
  unbind();
  buffer.rangeEnd = 14;
  source.open();
  expect(previous.currentTime).toBe(0);
  expect(current.currentTime).toBe(12);
  expect(buffer.removed).toEqual([[0, 9]]);
  player.close();
});
