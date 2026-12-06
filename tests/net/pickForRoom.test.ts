import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { pickForRoom, roomInstanceScore } from "../../src/net/directory";

// The vectors of p2party-server tests/door/pickForRoom.test.ts (branch
// feat/signaling-v8-door): both sides must rank instances identically, or a
// holder and an arrival would meet on different instances.
const sha512 = (text: string) =>
  new Uint8Array(createHash("sha512").update(text, "utf8").digest());
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");

/** Five instances; keys are fixed bytes, not real Ed25519 points. */
const instances = Array.from({ length: 5 }, (_, i) => ({
  origin: `https://s${String(i)}.example.org`,
  operator: {
    key:
      "ed25519." +
      b64url(
        sha512(`p2party/pick-for-room/test-key/v1\0${String(i)}`).subarray(
          0,
          32,
        ),
      ),
  },
  roles: { signal: { url: `wss://s${String(i)}.example.org/ws` } },
}));
const locator = (i: number) =>
  sha512(`p2party/pick-for-room/test-locator/v1\0${String(i)}`);
const order = (ranked: readonly { origin: string }[]) =>
  ranked.map((d) => d.origin.slice(8, 10)).join(",");

describe("pickForRoom", () => {
  test("reproduces the server's fixed vectors", () => {
    expect(instances.map((i) => i.operator.key)).toEqual([
      "ed25519.bNUqRs4-pX5oBgOy8aAPg18pnCHDhG2UacFHtfGpcdc",
      "ed25519.0WRHd9qagZdfoVYLUPMieVlDlt2lv7HsbtESIHhS6Kk",
      "ed25519.dFXszYdzf5bjrQdUtReWhwhatjkEyXc3-EICx26UgAY",
      "ed25519.Kdu1kcfKxw4iF_fVgBh8jBCBiNS5Qub5AQE0bkNBXn4",
      "ed25519.aG6Fz7axf4ua542FuP8eCBNZP48tlLTJsUMUmc-5yfE",
    ]);
    expect(Buffer.from(locator(0)).toString("hex").slice(0, 16)).toBe(
      "423fb9cd9f1537f4",
    );
    expect(
      Buffer.from(
        roomInstanceScore(
          locator(0),
          instances[0].origin,
          instances[0].operator.key,
        ),
      ).toString("hex"),
    ).toBe(
      "fe31cebdea0de3df1a663c3f33e28ce9f37c189700b34cccaca211c08a8fa418" +
        "24b4e199bb09c592e2c2ee7fb9b694bad7befcf9f0f7be9bf1c0f585c11c9f1c",
    );
    expect(order(pickForRoom(instances, "signal", locator(0)))).toBe(
      "s0,s4,s2,s1,s3",
    );
    expect(order(pickForRoom(instances, "signal", locator(1)))).toBe(
      "s3,s4,s1,s2,s0",
    );
    expect(order(pickForRoom(instances, "signal", locator(2)))).toBe(
      "s4,s0,s2,s3,s1",
    );
    expect(order(pickForRoom(instances, "signal", locator(3)))).toBe(
      "s3,s4,s0,s1,s2",
    );
  });

  test("skips down origins, duplicate origins and other roles", () => {
    const ranked = pickForRoom(
      [
        ...instances,
        { ...instances[0], operator: { key: "ed25519.other" } },
        {
          origin: "https://x.example.org",
          operator: { key: "k" },
          roles: {},
        },
      ],
      "signal",
      locator(0),
      new Set(["https://s0.example.org"]),
    );
    expect(order(ranked)).toBe("s4,s2,s1,s3");
    expect(() =>
      pickForRoom(instances, "signal", new Uint8Array(32)),
    ).toThrow();
  });

  test("removing one of five instances moves 20 ± 1 % of 10,000 rooms, all from it", () => {
    const locators = Array.from({ length: 10_000 }, (_, i) => locator(i));
    const first = locators.map(
      (l) => pickForRoom(instances, "signal", l)[0].origin,
    );
    for (const removed of instances) {
      const rest = instances.filter((i) => i !== removed);
      let moved = 0,
        fromRemoved = 0;
      for (const [k, l] of locators.entries()) {
        if (pickForRoom(rest, "signal", l)[0].origin === first[k]) continue;
        moved++;
        if (first[k] === removed.origin) fromRemoved++;
      }
      expect(moved / locators.length).toBeGreaterThanOrEqual(0.19);
      expect(moved / locators.length).toBeLessThanOrEqual(0.21);
      expect(fromRemoved).toBe(moved);
    }
  });
});
