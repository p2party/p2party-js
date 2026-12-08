import { expect, test } from "bun:test";
import { relayLeasePool } from "../src/relayLease";
test("busy, renewal on another eligible TURN operator and a single return per lease", async () => {
  const events: string[] = [];
  const operators = ["busy", "one", "two"].map((name) => ({
    seconds: 20,
    issuer: {
      async requestRelay() {
        events.push("ask " + name);
        if (name === "busy") throw Error("busy");
        return {
          username: name,
          credential: "test",
          urls: ["turn:" + name],
          expiresAtUnixSeconds: 20,
        };
      },
      async returnRelay() {
        events.push("return " + name);
      },
    },
  }));
  const pool = relayLeasePool(operators, () => 1000),
    signal = new AbortController().signal;
  const first = await pool.acquire(signal);
  expect(first.renewAt).toBe(16000);
  const next = await pool.acquire(signal);
  expect(next.credentials.username).toBe("two");
  await Promise.all([first.release(), first.release()]);
  await next.release();
  expect(events).toEqual([
    "ask busy",
    "ask one",
    "ask two",
    "return one",
    "return two",
  ]);
});
