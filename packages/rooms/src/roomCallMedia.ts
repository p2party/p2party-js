/** Live room media stays in bounded memory. The capture device is acquired only on a user toggle. */
export type RoomCallKind = "audio" | "video";
export const callKinds = ["audio", "video"] as const;
const formats = {
  audio: [
    "audio/webm;codecs=opus",
    "audio/mp4;codecs=mp4a.40.2",
    "audio/mp4;codecs=opus",
  ],
  video: [
    "video/webm;codecs=vp8",
    "video/mp4;codecs=avc1.42E01E",
    "video/webm;codecs=vp9",
  ],
} as const;
function sourceType() {
  const browser = globalThis as typeof globalThis & {
    ManagedMediaSource?: typeof MediaSource;
  };
  return browser.MediaSource ?? browser.ManagedMediaSource;
}
export function callFormats(kind: RoomCallKind) {
  const Source = sourceType();
  return formats[kind].filter(
    (m) =>
      globalThis.MediaRecorder?.isTypeSupported(m) &&
      Source?.isTypeSupported(m),
  );
}
export const MAX_LIVE_CHUNK = 256 * 1024;
/** Recorder intervals: voice in short chunks, for latency. */
const AUDIO_SLICE_MS = 20,
  VIDEO_SLICE_MS = 160;
/** A sender whose chunks wait this long for the link starts afresh. */
const SEND_LAG_MS = 480;
/** A decoder for one live stream. The caller attaches its URL to a media element. */
export class CallPlayback {
  private readonly source: MediaSource;
  readonly url: string;
  private buffer?: SourceBuffer;
  private readonly queue: { bytes: Uint8Array<ArrayBuffer>; level?: number }[] =
    [];
  private readonly levels: { start: number; end: number; level: number }[] = [];
  private bufferedEnd = 0;
  private player?: HTMLMediaElement;
  private lastTrim = -Infinity;
  private lastCatchUp = -Infinity;
  private appendLevel: number | null | undefined;
  private bytes = 0;
  private missingData = false;
  private closed = false;
  constructor(
    mime: string,
    private readonly failed: () => void,
    private restart: (() => void) | undefined = failed,
  ) {
    const Source = sourceType();
    if (!Source || !Source.isTypeSupported(mime))
      throw Error("Unsupported call media");
    this.source = new Source();
    this.url = URL.createObjectURL(this.source);
    this.source.addEventListener(
      "sourceopen",
      () => {
        if (this.closed) return;
        try {
          this.buffer = this.source.addSourceBuffer(mime);
          this.buffer.addEventListener("updateend", this.updated);
          this.buffer.addEventListener("error", this.failed);
          this.flush();
        } catch {
          this.failed();
        }
      },
      { once: true },
    );
  }
  push(bytes: Uint8Array<ArrayBuffer>, level?: number) {
    if (this.closed || this.missingData) return;
    if (
      this.bytes + bytes.length > 2 * MAX_LIVE_CHUNK ||
      this.queue.length >= 24
    ) {
      // Safari can defer sourceopen until the user plays the attached element.
      // Preserve its URL and the contiguous beginning of the recording.
      this.missingData = true;
      this.flush();
      return;
    }
    this.queue.push({ bytes, level });
    this.bytes += bytes.length;
    this.flush();
  }
  /** The sending microphone's level at this element's actual media clock. */
  voiceLevelAt(time: number) {
    for (let i = this.levels.length - 1; i >= 0; i--) {
      const interval = this.levels[i];
      if (time >= interval.start)
        return time < interval.end ? interval.level : undefined;
    }
    return undefined;
  }
  private readonly updated = () => {
    if (this.closed) return;
    try {
      const ranges = this.buffer?.buffered;
      if (this.appendLevel !== undefined && ranges?.length) {
        const last = ranges.length - 1,
          end = ranges.end(last);
        if (this.appendLevel !== null && end > this.bufferedEnd) {
          if (this.levels.length === 96) this.levels.shift();
          this.levels.push({
            start: Math.max(this.bufferedEnd, ranges.start(last)),
            end,
            level: this.appendLevel,
          });
        }
        this.bufferedEnd = end;
      }
      this.appendLevel = undefined;
      this.flush();
    } catch {
      this.failed();
    }
  };
  /** Bind the exact native consumer of this URL; an old view may unmount after its replacement. */
  bindPlayer(element: HTMLMediaElement) {
    this.player = element;
    return () => {
      if (this.player === element) this.player = undefined;
    };
  }
  private trim(buffer: SourceBuffer) {
    const ranges = buffer.buffered;
    if (!ranges.length) return false;
    const start = ranges.start(0),
      last = ranges.length - 1,
      end = ranges.end(last);
    if (end - start > 20) {
      // A decoder that refuses to seek or evict cannot accumulate an
      // unlimited live recording. Resume at the next encoder boundary.
      this.queue.length = 0;
      this.bytes = 0;
      this.missingData = true;
      return false;
    }
    if (end - start <= 10) return false;
    const player = this.player;
    // Existing URL-only consumers keep a bounded buffer without evicting an
    // unknown playhead. The next encoder boundary also bounds unbound players.
    if (!player || (player.src !== this.url && player.currentSrc !== this.url))
      return false;
    // A stalled decoder can sit inside the part we would otherwise evict.
    // Catch up to the live recording without changing its playing/paused state.
    if (
      end - player.currentTime > 8 &&
      player.readyState >= 1 &&
      !player.seeking &&
      end - this.lastCatchUp >= 1
    ) {
      this.lastCatchUp = end;
      player.currentTime = Math.max(ranges.start(last), end - 2);
    }
    if (player.seeking) return false;
    const cutoff = Math.min(end - 5, player.currentTime - 2);
    // Native decoders may round a removal to a keyframe or keep the same
    // buffered range. Its updateend must give queued appends a turn.
    if (cutoff - start < 1 || cutoff - this.lastTrim < 1) return false;
    this.lastTrim = cutoff;
    buffer.remove(start, cutoff);
    return true;
  }
  private readonly flush = () => {
    const b = this.buffer;
    if (
      this.closed ||
      !b ||
      b.updating ||
      this.appendLevel !== undefined ||
      this.source.readyState !== "open"
    )
      return;
    try {
      if (this.trim(b)) return;
      const next = this.queue.shift();
      if (next) {
        this.bytes -= next.bytes.length;
        this.appendLevel = next.level ?? null;
        b.appendBuffer(next.bytes);
      } else if (this.missingData && this.restart) {
        const restart = this.restart;
        this.restart = undefined;
        restart();
      }
    } catch {
      this.failed();
    }
  };
  close() {
    if (this.closed) return;
    this.closed = true;
    this.queue.length = 0;
    this.levels.length = 0;
    this.player = undefined;
    this.appendLevel = undefined;
    this.bytes = 0;
    this.restart = undefined;
    this.buffer?.removeEventListener("updateend", this.updated);
    this.buffer?.removeEventListener("error", this.failed);
    URL.revokeObjectURL(this.url);
  }
}
/** An encoder exists only while a confirmed recipient subscribes. Backpressure restarts at a fresh decoding boundary. */
export function encodeCall(
  track: MediaStreamTrack,
  mimeType: string,
  send: (
    start: boolean,
    bytes: Uint8Array<ArrayBuffer>,
    level?: number,
  ) => Promise<void>,
  interrupted: () => void,
  measure?: () => number | undefined,
) {
  const options =
    track.kind === "audio"
      ? { audioBitsPerSecond: 32_000 }
      : { videoBitsPerSecond: 300_000, videoKeyFrameIntervalDuration: 300 };
  const rec = new MediaRecorder(new MediaStream([track]), {
    mimeType,
    ...options,
  });
  const slice = track.kind === "audio" ? AUDIO_SLICE_MS : VIDEO_SLICE_MS;
  const lag = Math.ceil(SEND_LAG_MS / slice);
  let first = true,
    closed = false,
    queued = 0,
    writes = Promise.resolve();
  rec.ondataavailable = ({ data }) => {
    if (closed || !data.size) return;
    if (data.size > MAX_LIVE_CHUNK || queued >= lag) {
      interrupted();
      return;
    }
    const start = first;
    const level = measure?.();
    first = false;
    queued++;
    writes = writes
      .then(async () => {
        if (!closed)
          await send(start, new Uint8Array(await data.arrayBuffer()), level);
      })
      .catch(() => {
        if (!closed) interrupted();
      })
      .finally(() => {
        queued--;
      });
  };
  rec.onerror = () => {
    if (!closed) interrupted();
  };
  rec.start(slice);
  return () => {
    closed = true;
    rec.ondataavailable = null;
    rec.onerror = null;
    if (rec.state !== "inactive") rec.stop();
  };
}
