import { expect, spyOn, test } from "bun:test";
import { loadDirectory, pick } from "../../src/net/directory";
import {
  readServerDescriptor,
  relayAddresses,
  type ServerDescriptor,
} from "../../src/protocol/serverDescriptor";
import fixture from "../fixtures/server-descriptor-v1.json";

if (fixture.v !== 1) throw Error("The shared directory fixture must be v1");
const grants = fixture.roles.relay.grants.map((grant): "account" => {
  if (grant !== "account")
    throw Error("The shared signaling fixture grants relay access to accounts");
  return grant;
});
const vector: ServerDescriptor = {
  ...fixture,
  v: fixture.v,
  roles: { ...fixture.roles, relay: { ...fixture.roles.relay, grants } },
};

test("the browser verifies the origin-bound descriptor produced by p2party-server", async () => {
  const valid = await readServerDescriptor(
    vector,
    vector.origin,
    vector.issuedAt,
  );
  expect(valid).toEqual(vector);
  expect(valid?.operator).not.toBe(vector.operator);
  for (const [changed, origin, time] of [
    [vector, "https://mirror.example", vector.issuedAt],
    [
      { ...vector, origin: "https://mirror.example" },
      "https://mirror.example",
      vector.issuedAt,
    ],
    [{ ...vector, peers: [] }, vector.origin, vector.issuedAt],
    [vector, vector.origin, vector.issuedAt + 2 * 3600000 + 1],
    [
      { ...vector, operator: { ...vector.operator, name: "Different" } },
      vector.origin,
      vector.issuedAt,
    ],
  ] as const)
    expect(await readServerDescriptor(changed, origin, time)).toBeUndefined();
});

/**
 * What p2party-server serves at /.well-known/p2party-server.json, byte for
 * byte, signature included: fix/door-review-server at 8452386 started as
 * production's signaling host (signal, its operator's relay proxied with
 * its public addresses) and as its first introduction store (introduce,
 * lookup, the same relay), both signing with one operator key. Regenerate
 * both from the server a release is tested against; a change to what it
 * serves that this SDK does not read fails here.
 */
const served = ["signaling", "validator"].map((name) =>
  Bun.file(
    new URL(`../fixtures/served-descriptor-${name}.json`, import.meta.url),
  ),
);

test("the descriptors p2party-server serves are read as served", async () => {
  for (const file of served) {
    const bytes = await file.bytes();
    const body = JSON.parse(new TextDecoder().decode(bytes));
    const clock = spyOn(Date, "now").mockReturnValue(body.issuedAt);
    const request = spyOn(globalThis, "fetch").mockImplementation(
      Object.assign(async () => new Response(bytes), {
        preconnect: fetch.preconnect,
      }),
    );
    try {
      expect(await loadDirectory([body.origin])).toEqual([body]);
    } finally {
      request.mockRestore();
      clock.mockRestore();
    }
  }
});

test("resolving an invitation fetches just its approved origins without credentials or redirects", async () => {
  const clock = spyOn(Date, "now").mockReturnValue(vector.issuedAt);
  const origins: string[] = [];
  const receive = async (url: RequestInfo | URL, init?: RequestInit) => {
    const endpoint = new URL(String(url));
    expect(endpoint.pathname).toBe("/.well-known/p2party-server.json");
    expect(init?.credentials).toBe("omit");
    expect(init?.redirect).toBe("error");
    expect(init?.referrerPolicy).toBe("no-referrer");
    origins.push(endpoint.origin);
    return endpoint.origin === vector.origin
      ? Response.json(vector)
      : new Response(" ".repeat(17000));
  };
  const request = spyOn(globalThis, "fetch").mockImplementation(
    Object.assign(receive, { preconnect: fetch.preconnect }),
  );
  try {
    expect(
      await loadDirectory([
        vector.origin,
        vector.origin,
        "https://bad.example",
      ]),
    ).toEqual([vector]);
    expect(origins).toEqual([vector.origin, "https://bad.example"]);
    expect(origins).not.toContain(vector.peers[0]);
    await expect(loadDirectory(["http://bad.example"])).rejects.toThrow(
      "Invalid directory origins",
    );
    await expect(
      loadDirectory([vector.origin], AbortSignal.abort()),
    ).rejects.toThrow();
    expect(origins.length).toBe(2);
  } finally {
    request.mockRestore();
    clock.mockRestore();
  }
});

test("the planner prefers different operator keys and uses distinct origins for the same operator", () => {
  const first: ServerDescriptor = { ...vector, v: 1 };
  const second = { ...first, origin: "https://another.example" };
  const third = {
    ...first,
    origin: "https://third.example",
    operator: { ...first.operator, key: "a second signing key" },
  };
  expect(pick([first, second, third], "introduce")).toEqual({
    servers: [first, third],
    sameOperator: false,
  });
  expect(
    pick([first, second], "introduce", { prefer: [second.origin] }),
  ).toEqual({ servers: [second, first], sameOperator: true });
  expect(pick([first, first], "introduce").servers).toEqual([first]);
  expect(pick([first], "lookup")).toEqual({ servers: [], sameOperator: false });
  expect(
    pick([first, third], "signal", { prefer: [third.origin] }).servers,
  ).toEqual([third]);
});

test("a relay role names one to four public addresses, each in its one canonical text", async () => {
  // The vectors p2party-server's relayAddresses (src/net/directory.ts) is held to.
  expect(relayAddresses(["192.0.2.10"])).toBe(true);
  expect(relayAddresses(["2001:db8::10"])).toBe(true);
  expect(relayAddresses(["192.0.2.10", "2001:db8::10"])).toBe(true);
  expect(relayAddresses(["2001:DB8::10"])).toBe(false);
  expect(relayAddresses(["[2001:db8::10]"])).toBe(false);
  expect(relayAddresses(["fe80::1%eth0"])).toBe(false);
  expect(relayAddresses(["fe80::1%25eth0"])).toBe(false);
  expect(relayAddresses(["::ffff:192.0.2.10"])).toBe(false);
  expect(relayAddresses(["::ffff:c000:20a"])).toBe(false);
  expect(
    relayAddresses([
      "192.0.2.1",
      "192.0.2.2",
      "192.0.2.3",
      "192.0.2.4",
      "192.0.2.5",
    ]),
  ).toBe(false);
  expect(relayAddresses(["192.0.2.10", "192.0.2.10"])).toBe(false);
  // Other spellings of an address, and anything that is not one.
  for (const other of [
    "2001:0db8::10",
    "2001:db8:0:0:0:0:0:10",
    "192.0.2.010",
    " 192.0.2.10",
    "relay.example",
    "",
  ])
    expect(relayAddresses([other])).toBe(false);
  expect(relayAddresses([])).toBe(false);
  expect(relayAddresses("192.0.2.10")).toBe(false);
  expect(relayAddresses([10])).toBe(false);
  // A descriptor's relay role without the field, or with a bad one, is
  // refused before its signature is checked.
  const { addresses: _, ...withoutAddresses } = vector.roles.relay!;
  for (const relay of [
    withoutAddresses,
    { ...vector.roles.relay!, addresses: ["2001:DB8::10"] },
  ])
    expect(
      await readServerDescriptor(
        { ...vector, roles: { ...vector.roles, relay } },
        vector.origin,
        vector.issuedAt,
      ),
    ).toBeUndefined();
  expect(vector.roles.relay?.addresses).toEqual(["192.0.2.10", "2001:db8::10"]);
});
