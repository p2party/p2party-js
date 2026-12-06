import "./support/environment";
import { expect, test } from "bun:test";
import { GroupTextQueue } from "../../src/rooms/groupTextQueue";

test("a second Send waits for the first receipt and survives a failed delivery", async () => {
  const queue = new GroupTextQueue();
  const receipt = Promise.withResolvers<void>();
  const seen: string[] = [];
  const first = queue.send(async () => {
    seen.push("first");
    await receipt.promise;
  });
  const second = queue.send(async () => {
    seen.push("second");
  });
  await Promise.resolve();
  expect(seen).toEqual(["first"]);
  receipt.reject(Error("No receipt"));
  await expect(first).rejects.toThrow("No receipt");
  await second;
  expect(seen).toEqual(["first", "second"]);
});

test("queued texts keep the original audience and a changed membership cancels them", async () => {
  const queue = new GroupTextQueue();
  const head = new AbortController();
  const receipt = Promise.withResolvers<void>();
  const delivered: string[] = [];
  const first = queue.send(() => receipt.promise);
  const underOldHead = () =>
    queue.send(async () => {
      head.signal.throwIfAborted();
      delivered.push("old");
    });
  const waiting = Array.from({ length: 7 }, underOldHead);
  await expect(underOldHead()).rejects.toThrow("queued messages");
  head.abort();
  receipt.resolve();
  await first;
  const results = await Promise.allSettled(waiting);
  expect(results.every((result) => result.status === "rejected")).toBe(true);
  await queue.send(async () => {
    delivered.push("new");
  });
  expect(delivered).toEqual(["new"]);
});
