import "./support/environment";
import { expect, spyOn, test } from "bun:test";
import {
  groupEntryLink,
  introductionCommitment,
  introductionContact,
  newGroupEntry,
  protectGroupEntry,
  readGroupEntry,
  readIntroductionContact,
} from "../../src/rooms/groupIntroduction";
import { checkoutKey } from "../../src/rooms/hostedBlindChat";
import {
  operatorConsent,
  readOperators,
} from "../../src/rooms/introductionOperators";
import {
  bookOperators,
  operatorAccess,
  operatorBearers,
} from "../../src/rooms/operatorBooking";

const pair = readOperators([
  [
    "Κοινότητα",
    "https://a.test",
    "ed25519." + "a".repeat(43),
    "https://store.a.test",
  ],
  [
    "Coop 🌱",
    "https://b.test",
    "ed25519." + "b".repeat(43),
    "https://store.b.test",
  ],
]);

test("the reusable invitation certifies the names, order and stores that guests see", async () => {
  const entry = newGroupEntry("a".repeat(32), "b".repeat(64), true);
  entry.service = { kind: "operators", operators: pair };
  const anchor = "c".repeat(128),
    parent = "d".repeat(128);
  const link = await protectGroupEntry(entry, anchor, parent, undefined, true);
  const decoded = readGroupEntry(new URL(groupEntryLink(link)).hash);
  expect(decoded.service).toEqual(entry.service);
  const ticket = await introductionCommitment(introductionContact(link));
  const swapped = [pair[1], pair[0]] as typeof pair;
  expect(operatorConsent(pair)).not.toBe(operatorConsent(swapped));
  decoded.service = { kind: "operators", operators: swapped };
  await expect(
    readIntroductionContact(
      introductionContact(decoded),
      entry.groupId,
      anchor,
      ticket,
      parent,
    ),
  ).rejects.toThrow();
});

test("a failed second booking retires each attempted claim with only that operator's bearer", async () => {
  const root = checkoutKey(),
    claim = checkoutKey();
  const keys = await operatorBearers(pair, root, "checkout");
  const claims = await operatorBearers(pair, claim, "claim");
  expect(new Set([...keys, ...claims, root, claim]).size).toBe(6);
  const calls: string[] = [];
  const request = spyOn(globalThis, "fetch").mockImplementation((async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    const { origin, pathname } = new URL(String(input));
    const i = pair.findIndex((p) => p.store === origin);
    expect(i).toBeGreaterThanOrEqual(0);
    expect(new Headers(init?.headers).get("authorization")).toBe(
      "Bearer " + keys[i],
    );
    const body = JSON.parse(String(init?.body));
    expect(body.claim).toBe(claims[i]);
    const path = pathname.split("/").pop();
    calls.push(i + "/" + path);
    if (path === "group-finish") return Response.json({ closed: true });
    expect(body.splitRole).toBe(i === 0 ? "primary" : "secondary");
    if (i === 1)
      return Response.json({ error: "Unable to book" }, { status: 403 });
    return Response.json({
      price: 0,
      participants: { host: checkoutKey(), guest: checkoutKey() },
    });
  }) as unknown as typeof globalThis.fetch);
  try {
    await expect(
      bookOperators(pair, root, claim, new AbortController().signal),
    ).rejects.toThrow("Unable to book");
    expect(calls.slice(0, 2)).toEqual(["0/reserve", "1/reserve"]);
    expect(calls.slice(2).sort()).toEqual(["0/group-finish", "1/group-finish"]);
  } finally {
    request.mockRestore();
  }
});

test("each store gets its own seat and the shorter lease supplies a whole-millisecond SDK deadline", async () => {
  const seats: [string, string] = [checkoutKey(), checkoutKey()];
  const tickets = [checkoutKey(), checkoutKey()];
  const clock = spyOn(performance, "now")
    .mockReturnValueOnce(1.25)
    .mockReturnValueOnce(2.5)
    .mockReturnValue(3.75);
  const request = spyOn(globalThis, "fetch").mockImplementation((async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    const url = new URL(String(input));
    const i = pair.findIndex((p) => p.store === url.origin);
    expect(new Headers(init?.headers).get("authorization")).toBe(
      "Bearer " + seats[i],
    );
    expect(url.pathname).toBe("/service/meet");
    return Response.json({
      endsAt: Date.now() + 60_000,
      remainingMs: i === 0 ? 45_000 : 15_000,
      tickets: [tickets[i]],
    });
  }) as unknown as typeof globalThis.fetch);
  try {
    const access = await operatorAccess(
      pair,
      seats,
      new AbortController().signal,
    );
    expect(access.tickets).toEqual(tickets as [string, string]);
    expect(access.contactedStores).toEqual(
      pair.map((operator) => operator.store),
    );
    expect(access.remainingMs).toBe(14_998);
  } finally {
    request.mockRestore();
    clock.mockRestore();
  }
});
