import "./support/environment";
import { beforeEach, expect, test } from "bun:test";
import {
  beginConnectionTimeline,
  connectionAttempt,
  namedRelayProblems,
  recordNamedEvent,
  recordStage,
  timelineReport,
} from "../src/connectionTimeline";

beforeEach(() => recordStage("invitation-opened"));

test("relay errors apply only to the same peer and identifiers stay out of copied reports", () => {
  const attempt = connectionAttempt();
  recordNamedEvent(attempt, {
    stage: "relay-refused",
    detail: { peerId: "private-a", reason: "rate_limit" },
  });
  expect(namedRelayProblems().size).toBe(0);
  recordNamedEvent(attempt, {
    stage: "relay-refused",
    detail: { peerId: "private-b", reason: "relay_busy" },
  });
  recordNamedEvent(attempt, {
    stage: "relay-failed",
    detail: { peerId: "private-c" },
  });
  expect([...namedRelayProblems()]).toEqual([
    ["private-b", "relay-busy"],
    ["private-c", "relay-unreachable"],
  ]);
  recordNamedEvent(attempt, {
    stage: "path-upgraded",
    detail: { peerId: "private-c" },
  });
  expect([...namedRelayProblems()]).toEqual([["private-b", "relay-busy"]]);
  expect(timelineReport()).not.toContain("private-");
  expect(timelineReport()).not.toContain("rate_limit");
  recordStage("invitation-opened");
  recordNamedEvent(attempt, {
    stage: "relay-failed",
    detail: { peerId: "private-a" },
  });
  expect(namedRelayProblems().size).toBe(0);
});

test("the public report orders stages by elapsed milliseconds and starts fresh for the next invitation", () => {
  recordStage("reservation", { httpStatus: 200 });
  recordStage("admission-work", { durationMs: 1200 });
  recordStage("first-store-read");
  recordStage("store-clock", { offsetMs: -5000, rttMs: 42 });
  recordStage("ice-connected", { localType: "host", remoteType: "srflx" });
  const rows = timelineReport().split("\n");
  expect(rows.map((line) => line.split(" ")[1])).toEqual([
    "invitation-opened",
    "reservation",
    "admission-work",
    "first-store-read",
    "store-clock",
    "ice-connected",
  ]);
  const times = rows.map((line) => Number(/^\+(\d+)ms /.exec(line)?.[1]));
  expect(times[0]).toBe(0);
  expect(times).toEqual([...times].sort((a, b) => a - b));
  expect(rows[4]).toContain("offsetMs=-5000");
  recordStage("invitation-opened");
  expect(timelineReport()).toBe("+0ms invitation-opened");
});

test("late observations from the previous room cannot enter a fresh report", () => {
  const first = connectionAttempt();
  const next = beginConnectionTimeline();
  first.update("store-checkin", { bytesDownloaded: 831 });
  first.record("first-ack");
  next.update("ice-gathering", { hostCandidates: 1 });
  next.update("ice-gathering", { hostCandidates: 2 });
  expect(timelineReport().split("\n")).toHaveLength(2);
  expect(timelineReport()).toContain("hostCandidates=2");
});

test("unknown fields, addresses, names and identifiers cannot reach the clipboard report", () => {
  for (const value of [
    "192.0.2.1",
    "2001:db8::1",
    "a".repeat(64),
    "z".repeat(43),
    "my room",
    "https://example.test/#secret",
  ])
    expect(() => recordStage("ice-connected", { localType: value })).toThrow();
  for (const key of ["name", "candidate", "roomId", "a".repeat(43)])
    expect(() => recordStage("reservation", { [key]: 1 })).toThrow();
  expect(() => recordStage("store-clock", { rttMs: Infinity })).toThrow();
  expect(timelineReport()).toBe("+0ms invitation-opened");
});

test("two simultaneous ICE connections keep separate candidate counts", () => {
  const a = connectionAttempt(),
    b = connectionAttempt();
  a.update("ice-gathering", { hostCandidates: 2 });
  b.update("ice-gathering", { hostCandidates: 1 });
  a.update("ice-gathering", { hostCandidates: 3 });
  const rows = timelineReport().split("\n");
  expect(rows[1]).toEndWith("hostCandidates=3");
  expect(rows[2]).toEndWith("hostCandidates=1");
});
