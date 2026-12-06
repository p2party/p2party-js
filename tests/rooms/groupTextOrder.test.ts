import "./support/environment";
import { describe, expect, test } from "bun:test";
import { TextOrder } from "../../src/rooms/groupTextOrder";

const settled = async (p: Promise<unknown>) => {
  let done = false;
  void p.then(() => (done = true));
  await new Promise((r) => setTimeout(r, 5));
  return done;
};

describe("showing a sender's texts in signed order", () => {
  test("a later text waits for the one it follows, then both show in order", async () => {
    const order = new TextOrder(10_000),
      shown: string[] = [];
    const show = async (n: string, after: string) => {
      await order.wait("a", after);
      shown.push(n);
      order.shown("a", n);
    };
    await show("1", "0");
    // Text 3 follows text 2, which is still in flight.
    const third = show("3", "2");
    expect(await settled(third)).toBe(false);
    await show("2", "1");
    await third;
    expect(shown).toEqual(["1", "2", "3"]);
  });

  test("texts that follow nothing or a shown text never wait", async () => {
    const order = new TextOrder(10_000);
    expect(await settled(order.wait("a", "0"))).toBe(true);
    order.shown("a", "41");
    expect(await settled(order.wait("a", "41"))).toBe(true);
    expect(await settled(order.wait("a", "7"))).toBe(true);
    expect(order.passed("a", "42")).toBe(false);
  });

  test("before anything from a sender is shown, a text still waits for its predecessor", async () => {
    // After a reload, a re-sealed later text can arrive first.
    const order = new TextOrder(10_000);
    const later = order.wait("b", "9");
    expect(await settled(later)).toBe(false);
    order.shown("b", "9");
    expect(await settled(later)).toBe(true);
  });

  test("a predecessor that never comes holds a text only once and briefly", async () => {
    const order = new TextOrder(30);
    order.shown("a", "1");
    const started = performance.now();
    await order.wait("a", "5");
    expect(performance.now() - started).toBeGreaterThanOrEqual(25);
  });

  test("a predecessor that is being shown is waited for past the hold", async () => {
    const order = new TextOrder(20);
    order.shown("a", "1");
    order.arrived("a", "2");
    const third = order.wait("a", "2");
    await new Promise((r) => setTimeout(r, 60));
    expect(await settled(third)).toBe(false);
    order.shown("a", "2");
    expect(await settled(third)).toBe(true);
  });

  test("a predecessor that fails to show holds its successor only briefly", async () => {
    const order = new TextOrder(20);
    order.shown("a", "1");
    const third = order.wait("a", "2");
    order.arrived("a", "2");
    await new Promise((r) => setTimeout(r, 40));
    expect(await settled(third)).toBe(false);
    order.abandoned("a", "2");
    await new Promise((r) => setTimeout(r, 40));
    expect(await settled(third)).toBe(true);
  });

  test("an abort releases a waiting text with its reason", async () => {
    const order = new TextOrder(10_000),
      controller = new AbortController();
    order.shown("a", "1");
    const waiting = order.wait("a", "3", controller.signal);
    controller.abort(new Error("epoch changed"));
    await expect(waiting).rejects.toThrow("epoch changed");
  });
});
