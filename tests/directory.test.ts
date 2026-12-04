import { expect, spyOn, test } from "bun:test";
import {
  loadDirectory,
  pick,
  readServerDescriptor,
  type ServerDescriptor,
} from "../src/directory";
import fixture from "./fixtures/server-descriptor-v1.json";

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
