/** Measure the existing microphone track, without routing it to an output. */
export function openRoomVoiceMeter() {
  let context: AudioContext;
  try {
    context = new AudioContext();
  } catch {
    return undefined;
  }
  // Called during the microphone gesture. Capture permission may resolve later.
  void context.resume().catch(() => {});
  let source: MediaStreamAudioSourceNode | undefined;
  let analyser: AnalyserNode | undefined;
  let track: MediaStreamTrack | undefined;
  let samples: Float32Array<ArrayBuffer> | undefined;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    source?.disconnect();
    analyser?.disconnect();
    track = undefined;
    samples = undefined;
    void context.close().catch(() => {});
  };
  return {
    attach(microphone: MediaStreamTrack) {
      if (closed) return;
      try {
        analyser = context.createAnalyser();
        analyser.fftSize = 1024;
        source = context.createMediaStreamSource(new MediaStream([microphone]));
        source.connect(analyser);
        track = microphone;
        samples = new Float32Array(analyser.fftSize);
      } catch {
        close();
      }
    },
    /** A linear display scale from -60 to -6 dBFS. Zero includes silence. */
    level(): number | undefined {
      if (!track || !analyser || !samples || context.state !== "running")
        return undefined;
      if (track.readyState !== "live" || track.enabled === false || track.muted)
        return 0;
      try {
        analyser.getFloatTimeDomainData(samples);
        let energy = 0;
        for (const sample of samples) energy += sample * sample;
        const db = 10 * Math.log10(energy / samples.length);
        return Math.max(0, Math.min(1, (db + 60) / 54));
      } catch {
        return undefined;
      } finally {
        samples.fill(0);
      }
    },
    close,
  };
}
