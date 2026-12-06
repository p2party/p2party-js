import { expect, test } from "bun:test";
import { pairedStoreClock } from "../../../examples/browser-rendezvous/storeClock";

const utcOrigin = () => Math.floor(Date.now() - performance.now());
const offsetMs = (clock: ReturnType<typeof pairedStoreClock>) =>
  Number(clock.nowMs()) - Date.now();

test("one store, repeated samples from one origin, and malformed timestamps cannot set the schedule", () => {
  const clock = pairedStoreClock(25);
  const stamp = String(utcOrigin() + 5_000);
  clock.observe("first", stamp, 0, 10);
  clock.observe("first", stamp, 1, 2);
  clock.observe("second", "NaN", 0, 10);
  clock.observe("second", null, 0, 10);
  expect(Math.abs(offsetMs(clock))).toBeLessThan(3);
  expect(clock.problem).toBeUndefined();
});

test("the overlapping part of asymmetric return paths sets the carrier schedule", () => {
  const clock = pairedStoreClock(25);
  const origin = utcOrigin() + 5_000;
  clock.observe("first", String(origin + 10), 0, 80);
  clock.observe("second", String(origin + 80), 0, 85);
  expect(clock.problem).toBeUndefined();
  expect(clock.uncertain).toBe(false);
  expect(Math.abs(offsetMs(clock) - 5_000)).toBeLessThan(10);
});

test("wide mobile intervals preserve plausible device time and still correct whole-window offsets", () => {
  for (const driftMs of [0, -2_000, 5_000]) {
    const clock = pairedStoreClock(25);
    const origin = utcOrigin() + driftMs;
    clock.observe("first", String(origin + 100), 0, 135);
    clock.observe("second", String(origin + 90), 0, 130);
    expect(clock.problem).toBeUndefined();
    expect(clock.uncertain).toBe(true);
    const expected = driftMs === 0 ? 0 : driftMs + 28;
    expect(Math.abs(offsetMs(clock) - expected)).toBeLessThan(5);
  }
});

test("two stores with incompatible time intervals stop the pair", () => {
  const clock = pairedStoreClock(25);
  const origin = utcOrigin();
  clock.observe("first", String(origin), 0, 150);
  clock.observe("second", String(origin + 3_000), 0, 90);
  expect(clock.problem?.message).toContain("disagree");
  expect(Math.abs(offsetMs(clock))).toBeLessThan(3);
});
