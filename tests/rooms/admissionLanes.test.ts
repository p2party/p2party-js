import { describe, expect, test } from "bun:test";
import {
  AdmissionLanes,
  admissionCharged,
  DoorUnanswered,
} from "../../src/rooms/admissionLanes";

/** A task the test finishes by hand. */
function held() {
  let finish!: (error?: unknown) => void;
  const done = new Promise<void>((resolve, reject) => {
    finish = (error) => (error === undefined ? resolve() : reject(error));
  });
  return { task: () => done, finish };
}
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("door admissions", () => {
  test("one at a time; a door's own queue fills without turning another door away", async () => {
    const lanes = new AdmissionLanes(2);
    const order: string[] = [];
    const a1 = held(),
      a2 = held();
    const first = lanes.run("door", () => (order.push("a1"), a1.task()));
    const second = lanes.run("door", () => (order.push("a2"), a2.task()));
    // The typed door's queue is full: a third there is busy.
    await expect(lanes.run("door", async () => {})).rejects.toThrow("busy");
    // The link's door still takes its guest, after the one running now.
    const link = lanes.run("link", async () => void order.push("link"));
    await tick();
    expect(order).toEqual(["a1"]);
    a1.finish();
    await first;
    await link;
    await tick();
    // The queues took turns: the link's guest came before the door's second.
    expect(order).toEqual(["a1", "link", "a2"]);
    a2.finish();
    await second;
  });

  test("an admission with no valid answer stops its holder's queue for the penalty", async () => {
    let now = 1_000;
    const lanes = new AdmissionLanes(2, 60_000, () => now);
    await expect(
      lanes.run(
        "door:holder",
        () => Promise.reject(new DoorUnanswered()),
        true,
      ),
    ).rejects.toBeInstanceOf(DoorUnanswered);
    expect(lanes.penalized("door:holder")).toBe(true);
    await expect(
      lanes.run("door:holder", async () => {}, true),
    ).rejects.toThrow("waits");
    // Another holder is not charged.
    await lanes.run("door:other", async () => {}, true);
    now += 60_001;
    expect(lanes.penalized("door:holder")).toBe(false);
    await lanes.run("door:holder", async () => {}, true);
    // A time-out is charged too; a failure of the room's own is not.
    const timeout = new DOMException("late", "TimeoutError");
    await expect(
      lanes.run("door:holder", () => Promise.reject(timeout), true),
    ).rejects.toBe(timeout);
    expect(lanes.penalized("door:holder")).toBe(true);
    now += 60_001;
    await expect(
      lanes.run(
        "door:holder",
        () => Promise.reject(Error("The room changed.")),
        true,
      ),
    ).rejects.toThrow("changed");
    expect(lanes.penalized("door:holder")).toBe(false);
    // Without a penalty, a queue is never stopped.
    await expect(
      lanes.run("door", () => Promise.reject(new DoorUnanswered())),
    ).rejects.toBeInstanceOf(DoorUnanswered);
    expect(lanes.penalized("door")).toBe(false);
  });

  test("what is charged", () => {
    expect(admissionCharged(new DoorUnanswered())).toBe(true);
    expect(admissionCharged(new DOMException("t", "TimeoutError"))).toBe(true);
    expect(admissionCharged(Error("The room is busy admitting others."))).toBe(
      false,
    );
    expect(admissionCharged(undefined)).toBe(false);
  });
});
