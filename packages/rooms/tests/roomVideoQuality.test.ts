import { expect, test } from "bun:test";
import { RoomVideoQuality } from "../src/roomVideoQuality";

test("loss reduces video first, preserves a video-only call, and restores a paused camera", () => {
  for (const speech of [true, false]) {
    const quality = new RoomVideoQuality();
    let now = 0;
    for (let i = 0; i < 8; i++)
      quality.sample((now += 1000), 25000, true, speech, true);
    expect(quality.encoding.active).toBe(!speech);
    expect(quality.encoding.maxFramerate).toBe(4);
    // A paused encoder supplies no fresh video stats. It must still try again.
    quality.sample((now += 8000), undefined, false, speech, false);
    expect(quality.encoding.active).toBe(true);
    for (let i = 0; i < 24; i++)
      quality.sample((now += 1000), 650000, false, speech, true);
    expect(quality.encoding.maxFramerate).toBe(24);
  }
});
