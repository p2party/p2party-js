/** Per-recipient limits. The browser's congestion controller may send less at every step. */
const limits = [
  { maxBitrate: 650000, maxFramerate: 24, scaleResolutionDownBy: 1 },
  { maxBitrate: 220000, maxFramerate: 15, scaleResolutionDownBy: 1.5 },
  { maxBitrate: 80000, maxFramerate: 8, scaleResolutionDownBy: 2.5 },
  { maxBitrate: 35000, maxFramerate: 4, scaleResolutionDownBy: 3 },
];
export class RoomVideoQuality {
  private step = 0;
  private bad = 0;
  private good = 0;
  private pausedAt = 0;
  private probeUntil = 0;
  get encoding() {
    return { ...limits[Math.min(this.step, 3)], active: this.step < 4 };
  }
  sample(
    now: number,
    bandwidth: number | undefined,
    impaired: boolean,
    speech: boolean,
    observed: boolean,
  ) {
    const before = this.step;
    if (this.step === 4) {
      // A paused sender cannot measure new video capacity. Send a small probe.
      if (!speech || now - this.pausedAt >= 8000) this.step = 3;
    } else if (observed) {
      const floor = [300000, 135000, 60000, 30000][this.step];
      // A capped sender can report its own cap as the available bandwidth for
      // minutes. Try one higher cap after clean delivery; back down on loss or delay.
      const weak =
        impaired ||
        (now >= this.probeUntil &&
          this.step < 3 &&
          bandwidth !== undefined &&
          bandwidth < floor);
      this.bad = weak ? this.bad + 1 : 0;
      this.good = impaired ? 0 : this.good + 1;
      if (this.good >= 6 && this.step > 0) this.step--;
      else if (this.bad >= 2 && (impaired || this.good < 3))
        this.step = Math.min(speech ? 4 : 3, this.step + 1);
    }
    if (this.step === before) return false;
    this.bad = this.good = 0;
    if (this.step === 4) this.pausedAt = now;
    if (this.step < before) this.probeUntil = now + 8000;
    return true;
  }
}
