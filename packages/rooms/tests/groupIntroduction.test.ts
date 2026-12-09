import "./support/environment";
import {
  contactSuites,
  isContactPqSuite,
  signingIdentityId,
} from "../../session/src/contactVerifier";
import { expect, spyOn, test } from "bun:test";
import * as connection from "../src/blindConnection";
import { discoveryProblem, IntroductionError } from "../src/connectionProblems";
import type { DynamicGroup } from "../src/dynamicGroupTransport";
import {
  groupEntryLink,
  enterGroup,
  listenForGuest,
  protectGroupEntry,
  introductionContact,
  introductionCommitment,
  readIntroductionContact,
  signGuestReply,
  verifyGuestReply,
  newGroupEntry,
  meetGroup,
  readGroupEntry,
  recoveryOpeningAllowed,
} from "../src/groupIntroduction";
import type { OperatorPair } from "../src/introductionOperators";
import {
  activateHosted,
  checkoutKey,
  groupOpeningStatus,
  hostedStores,
  offersPaidIntroductions,
  reserveHosted,
} from "../src/hostedBlindChat";
import { groupOpenings } from "../src/groupOpenings";
import { roomBlindRendezvous } from "../src/services";
import { encodePrivateFields } from "../src/privateInviteFields";
import {
  BLIND_GROUP_INVITE_PREFIX,
  privateGroupInviteFragment,
} from "../src/privateGroupInviteRoute";

test("recovery contacts cannot transfer the returning browser's consent to another operator", async () => {
  const entry = await protectGroupEntry(
    newGroupEntry("a".repeat(32), "b".repeat(64), true),
    "c".repeat(128),
    "d".repeat(128),
    undefined,
    true,
  );
  const pair: OperatorPair = [
    {
      name: "One",
      origin: "https://one.test",
      store: "https://store.one.test",
      key: "ed25519." + "A".repeat(43),
    },
    {
      name: "Two",
      origin: "https://two.test",
      store: "https://store.two.test",
      key: "ed25519." + "B".repeat(43),
    },
  ];
  expect(recoveryOpeningAllowed(entry)).toBe(true);
  expect(recoveryOpeningAllowed(entry, pair)).toBe(false);
  const selected = {
    ...entry,
    service: { kind: "operators" as const, operators: pair },
  };
  expect(recoveryOpeningAllowed(selected, pair)).toBe(true);
  expect(recoveryOpeningAllowed(selected)).toBe(false);
  for (const changed of [
    { key: "ed25519." + "C".repeat(43) },
    { origin: "https://other.test" },
    { store: "https://other.test" },
    { name: "Other" },
  ]) {
    expect(
      recoveryOpeningAllowed(selected, [{ ...pair[0], ...changed }, pair[1]]),
    ).toBe(false);
  }
  expect(recoveryOpeningAllowed({ ...entry, expires: Date.now() + 1000 })).toBe(
    false,
  );
});

test("a missed window counts once and the slow-link threshold is strictly over 20%", () => {
  expect(discoveryProblem(0, 0)).toBe("missing");
  expect(discoveryProblem(4, 1)).toBe("missing");
  expect(discoveryProblem(3, 1)).toBe("slow");
});

test("the first hosted activation request asks the service to wait for its peer", async () => {
  const seat = checkoutKey();
  const tickets: [string, string] = [checkoutKey(), checkoutKey()];
  const observed: { prefer?: string | null } = {};
  const gateway = spyOn(globalThis, "fetch").mockImplementation((async (
    _url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    observed.prefer = new Headers(init?.headers).get("prefer");
    return Response.json({
      endsAt: Date.now() + 10_000,
      remainingMs: 10_000,
      tickets,
    });
  }) as unknown as typeof fetch);
  try {
    const result = await activateHosted(seat, AbortSignal.timeout(1000));
    expect(result.tickets).toEqual(tickets);
    expect(observed.prefer === "wait=6").toBe(true);
  } finally {
    gateway.mockRestore();
  }
});

test("a failed direct path stops the current introduction after one guest reservation; each side scouts its candidates first", async () => {
  const entry = newGroupEntry("a".repeat(32), "b".repeat(64), false);
  entry.authority = { anchor: "", parent: "", verifier: "" };
  const entered: string[] = [];
  const group = {
    activeIntroduction: () => ({ entry }),
    cancelInvite: () => {},
    enteredThrough: (origin: string) => entered.push(origin),
    scout: () => scouts.push(connections.length),
  } as unknown as DynamicGroup;
  const seats = { host: checkoutKey(), guest: checkoutKey() };
  const paths: string[] = [];
  // When each side looked at its own candidates: the number of
  // introductions begun by then.
  const scouts: number[] = [];
  const connections: unknown[] = [];
  const gateway = spyOn(globalThis, "fetch").mockImplementation((async (
    url: RequestInfo | URL,
  ) => {
    const path = new URL(String(url)).pathname;
    paths.push(path);
    if (path === "/service/reserve")
      return Response.json({ price: 0, participants: seats });
    if (path === "/service/pending") return Response.json(seats);
    throw new Error("Unexpected request");
  }) as unknown as typeof globalThis.fetch);
  const direct = spyOn(connection, "connectBlindPeer").mockImplementation(
    (options) => {
      connections.push(options);
      return Promise.reject(new IntroductionError("direct"));
    },
  );
  try {
    const options = {
      group,
      entry,
      lookup: true,
      signal: AbortSignal.timeout(3000),
    };
    await expect(
      enterGroup({ ...options, host: false }),
    ).rejects.toBeInstanceOf(IntroductionError);
    await expect(
      listenForGuest({ ...options, host: true }),
    ).rejects.toBeInstanceOf(IntroductionError);
    expect(direct).toHaveBeenCalledTimes(2);
    expect(paths).toEqual(["/service/reserve", "/service/pending"]);
    // The guest, having claimed, and the member, having found the opening,
    // each looked at its candidates before the two browsers met.
    expect(scouts).toEqual([0, 1]);
    // R1 (D26): the guest and the member serving the link each reached the
    // stores of the link's operator, so each counts that operator as
    // contacted. A member carried back by the others reached none.
    expect(new Set(entered)).toEqual(new Set([hostedStores()[0]]));
    const before = entered.length;
    await expect(
      meetGroup({ ...options, host: false, membersOnly: true }),
    ).rejects.toThrow();
    expect(entered).toHaveLength(before);
  } finally {
    direct.mockRestore();
    gateway.mockRestore();
  }
});

test("a guest's introduction module loads while its reservation solves the admission work", async () => {
  const entry = newGroupEntry("a".repeat(32), "b".repeat(64), false);
  entry.authority = { anchor: "", parent: "", verifier: "" };
  const group = {
    activeIntroduction: () => ({ entry }),
    cancelInvite: () => {},
    enteredThrough: () => {},
    scout: () => {},
  } as unknown as DynamicGroup;
  const seats = { host: checkoutKey(), guest: checkoutKey() };
  const order: string[] = [];
  const gateway = spyOn(globalThis, "fetch").mockImplementation((async (
    url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    if (new URL(String(url)).pathname !== "/service/reserve")
      throw new Error("Unexpected request");
    if (!JSON.parse(String(init?.body)).work) {
      order.push("work asked");
      return Response.json(
        {
          error: "Solve the admission work first.",
          code: "puzzle_required",
          challenge: "p2party admission SHA-512 vector 1",
          difficulty: 12,
          expiresAt: 1,
        },
        { status: 428 },
      );
    }
    order.push("work done");
    return Response.json({ price: 0, participants: seats });
  }) as unknown as typeof globalThis.fetch);
  const introduction = roomBlindRendezvous();
  const load = spyOn(introduction, "load").mockImplementation(() => {
    order.push("module loading");
    return Promise.reject(new Error("No blind-discovery module in tests"));
  });
  const direct = spyOn(connection, "connectBlindPeer").mockRejectedValue(
    new IntroductionError("direct"),
  );
  try {
    await expect(
      meetGroup({
        group,
        entry,
        host: false,
        lookup: false,
        signal: AbortSignal.timeout(3000),
      }),
    ).rejects.toBeInstanceOf(IntroductionError);
    expect(order).toEqual(["module loading", "work asked", "work done"]);
    expect(load).toHaveBeenCalledTimes(1);
  } finally {
    direct.mockRestore();
    load.mockRestore();
    gateway.mockRestore();
  }
});

test("the introduction countdown uses the gateway's duration with a fast phone clock", async () => {
  const tickets = [checkoutKey(), checkoutKey()];
  const request = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({ endsAt: Date.now() - 2000, remainingMs: 1800, tickets }),
  );
  try {
    expect(
      await activateHosted(checkoutKey(), AbortSignal.timeout(1000)),
    ).toEqual({
      remainingMs: 1800,
      tickets: tickets as [string, string],
      contactedStores: [hostedStores()[0]],
    });
  } finally {
    request.mockRestore();
  }
});

test("a sponsored reservation recovers a lost reply using the same opening and guest claim", async () => {
  const requests: {
    authorization: string | null;
    body: BodyInit | null | undefined;
  }[] = [];
  const seats = { host: checkoutKey(), guest: checkoutKey() };
  const fetch = spyOn(globalThis, "fetch").mockImplementation((async (
    _url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    requests.push({
      authorization: new Headers(init?.headers).get("authorization"),
      body: init?.body,
    });
    if (requests.length === 1) throw new TypeError("Connection interrupted");
    if (requests.length === 2)
      return new Response("Temporarily unavailable", { status: 503 });
    return Response.json({ price: 0, participants: seats });
  }) as unknown as typeof globalThis.fetch);
  try {
    const key = checkoutKey(),
      claim = checkoutKey();
    expect(
      await reserveHosted(key, 0, 0, AbortSignal.timeout(4000), claim),
    ).toEqual(seats);
    expect(requests).toHaveLength(3);
    expect(requests[0].authorization).toBe("Bearer " + key);
    expect(JSON.parse(requests[0].body as string).claim).toBe(claim);
    expect(requests.slice(1)).toEqual([requests[0], requests[0]]);
  } finally {
    fetch.mockRestore();
  }
});

test("authorization errors and paid checkouts do not trigger automatic reservation attempts", async () => {
  const fetch = spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(
      Response.json({ error: "Admission refused." }, { status: 403 }),
    )
    .mockResolvedValueOnce(new Response("Maintenance", { status: 503 }));
  try {
    const signal = AbortSignal.timeout(3000);
    await expect(reserveHosted(checkoutKey(), 0, 0, signal)).rejects.toThrow(
      "Admission refused.",
    );
    await expect(reserveHosted(checkoutKey(), 1, 1, signal)).rejects.toThrow(
      "could not be reached",
    );
    expect(fetch).toHaveBeenCalledTimes(2);
  } finally {
    fetch.mockRestore();
  }
});

test("pasting a public private-group invitation opens the same local fragment as visiting it", () => {
  const group = newGroupEntry("a".repeat(32), "b".repeat(64), true);
  const url = new URL(groupEntryLink(group));
  for (const text of [
    url.href,
    url.origin + url.hash,
    url.hash,
    url.hash.slice(1),
    "  " + url.href + "\n",
  ]) {
    const fragment = privateGroupInviteFragment(text);
    expect(fragment).toBe(url.hash);
    expect(readGroupEntry(text)).toEqual(group);
  }
  for (const link of [
    "https://example.org/",
    "http://p2party.com/",
    "https://p2party.com/other",
    "https://p2party.com/?next=",
    "https://p2party.com@elsewhere.test/",
  ])
    expect(privateGroupInviteFragment(link + url.hash)).toBeUndefined();
});

test("an idle host renews the advertised long polls until notified, while a guest scan returns immediately", async () => {
  const waits: (string | null)[] = [];
  const request = spyOn(globalThis, "fetch").mockImplementation((async (
    _url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    waits.push(new Headers(init?.headers).get("prefer"));
    return Response.json(
      waits.length === 4
        ? { available: true }
        : { waiting: true, waitSeconds: 5 },
    );
  }) as unknown as typeof globalThis.fetch);
  try {
    const signal = AbortSignal.timeout(3000),
      opening = checkoutKey();
    expect(await groupOpeningStatus(opening, signal, false)).toBe("waiting");
    expect(await groupOpeningStatus(opening, signal)).toBe("ready");
    expect(waits).toEqual([null, null, "wait=5", "wait=5"]);
  } finally {
    request.mockRestore();
  }
});

test("a guest waits across the UTC reset and claims the new window without another visit", async () => {
  const now = Date.now.bind(Date);
  const start = now();
  const midnight = Date.UTC(2026, 11, 2);
  const time = spyOn(Date, "now").mockImplementation(
    () => midnight - 500 + now() - start,
  );
  const guest = checkoutKey();
  const keys: string[] = [];
  const request = spyOn(globalThis, "fetch").mockImplementation((async (
    _url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    keys.push(new Headers(init?.headers).get("authorization")!);
    if (keys.length === 1)
      return Response.json(
        { code: "daily_allowance" },
        { status: 429, headers: { "retry-after": "1" } },
      );
    return Response.json({
      price: 0,
      participants: { host: checkoutKey(), guest },
    });
  }) as unknown as typeof globalThis.fetch);
  try {
    const openings = await groupOpenings({
      key: checkoutKey(),
      secret: checkoutKey(),
    });
    const waits: (number | undefined)[] = [];
    const { opening } = await openings.claim(
      AbortSignal.timeout(3000),
      (until) => waits.push(until),
    );
    expect(waits).toHaveLength(1);
    expect(waits[0]).toBeGreaterThanOrEqual(midnight);
    expect(keys).toHaveLength(2);
    expect(keys[0]).not.toBe(keys[1]);
    expect(opening.guestSeat).toBe(guest);
  } finally {
    request.mockRestore();
    time.mockRestore();
  }
});

test("closing the tab cancels an overnight wait without reserving any more seats", async () => {
  const controller = new AbortController();
  const request = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(
      {
        error:
          "Today's introduction allowance has been used. Try again after midnight UTC.",
      },
      { status: 429 },
    ),
  );
  try {
    const openings = await groupOpenings({
      key: checkoutKey(),
      secret: checkoutKey(),
    });
    await expect(
      openings.claim(controller.signal, (until) => {
        expect(new Date(until!).getUTCHours()).toBe(0);
        controller.abort(new Error("Guest closed the tab"));
      }),
    ).rejects.toThrow("Guest closed the tab");
    expect(request).toHaveBeenCalledTimes(1);
  } finally {
    request.mockRestore();
  }
});

test("a sponsored, reserved or custom introduction pins the same group and coordinator", () => {
  const group = newGroupEntry("a".repeat(32), "c".repeat(64), false);
  const guest = checkoutKey();
  const services = [
    undefined,
    { kind: "reserved" as const, guest },
    {
      kind: "custom" as const,
      origins: ["https://alpha.example", "https://beta.example"] as [
        string,
        string,
      ],
      windowMs: 500,
    },
  ];
  for (const service of services) {
    const entry = { ...group, service };
    const url = new URL(groupEntryLink(entry));
    expect(url.origin).toBe("https://p2party.com");
    expect(url.search).toBe("");
    expect(readGroupEntry(url.hash)).toMatchObject(group);
    expect(readGroupEntry(url.hash).service).toEqual(service);
  }
  const fields = [
    group.groupId,
    group.coordinator,
    group.key,
    group.secret,
    group.expires,
    false,
  ];
  const parse = (service: unknown) =>
    readGroupEntry(
      encodePrivateFields(BLIND_GROUP_INVITE_PREFIX, [...fields, service]),
    );
  expect(() =>
    parse(["custom", "http://alpha.example", "https://beta.example", 500]),
  ).toThrow();
  expect(() => parse(["reserved", guest, checkoutKey()])).toThrow();
  expect(() =>
    parse(["custom", "https://alpha.example", "https://alpha.example", 500]),
  ).toThrow();
});

test("a successor can listen with a certified contact, while only the invitation holder can sign the fresh reply", async () => {
  const room = newGroupEntry("a".repeat(32), "c".repeat(64), true);
  const anchor = "b".repeat(128),
    parent = "d".repeat(128),
    hostSeat = checkoutKey();
  room.service = { kind: "reserved", guest: checkoutKey() };
  const entry = await protectGroupEntry(room, anchor, parent, hostSeat);
  const guest = readGroupEntry(new URL(groupEntryLink(entry)).hash);
  expect(guest).toEqual(entry);
  const backup = introductionContact(entry, hostSeat);
  const ticket = await introductionCommitment(backup);
  const restored = await readIntroductionContact(
    backup,
    room.groupId,
    anchor,
    ticket,
    parent,
  );
  expect(restored.entry.authority?.seed).toBeUndefined();
  expect(() => readGroupEntry(new URL(backup.link).hash)).toThrow();
  expect(groupEntryLink(guest)).not.toContain(hostSeat);
  await expect(
    readIntroductionContact(
      { ...backup, hostSeat: checkoutKey() },
      room.groupId,
      anchor,
      ticket,
      parent,
    ),
  ).rejects.toThrow();
  await expect(
    readIntroductionContact(
      backup,
      room.groupId,
      anchor,
      ticket,
      "f".repeat(128),
    ),
  ).rejects.toThrow();
  await expect(
    signGuestReply(restored.entry, ticket, "reply"),
  ).rejects.toThrow();
  const proof = await signGuestReply(
    guest,
    ticket,
    "fresh offer and guest fingerprint",
  );
  expect(await verifyGuestReply(restored.entry, ticket, proof)).toBe(
    "fresh offer and guest fingerprint",
  );
  await expect(
    verifyGuestReply(restored.entry, ticket, proof + "changed"),
  ).rejects.toThrow();
  await expect(
    verifyGuestReply(restored.entry, anchor, proof),
  ).rejects.toThrow();
  const tampered = { ...restored.entry, key: checkoutKey() };
  await expect(
    readIntroductionContact(
      introductionContact(tampered, hostSeat),
      room.groupId,
      anchor,
      ticket,
      parent,
    ),
  ).rejects.toThrow();
});

test("a new host can share the identical permanent group link", async () => {
  const base = newGroupEntry("a".repeat(32), "c".repeat(64), true),
    anchor = "b".repeat(128),
    parent = "d".repeat(128);
  const link = await protectGroupEntry(base, anchor, parent, undefined, true);
  const backup = introductionContact(link);
  const ticket = await introductionCommitment(backup);
  const saved = await readIntroductionContact(
    backup,
    base.groupId,
    anchor,
    ticket,
    parent,
  );
  expect(saved.entry.expires).toBe(0);
  expect(groupEntryLink(saved.entry)).toBe(groupEntryLink(link));
  const signature = await signGuestReply(link, ticket, "Guest two");
  expect(await verifyGuestReply(saved.entry, ticket, signature)).toBe(
    "Guest two",
  );
});

for (const suite of Object.keys(contactSuites).filter(isContactPqSuite)) {
  test(
    suite + " invitation signs a fresh guest reply after the host changes",
    async () => {
      const coordinator = signingIdentityId({
        suite,
        fingerprint: "c".repeat(128),
      });
      const room = newGroupEntry("a".repeat(32), coordinator, true);
      const anchor = "b".repeat(128),
        parent = "d".repeat(128);
      const entry = await protectGroupEntry(
        room,
        anchor,
        parent,
        undefined,
        true,
      );
      const guest = readGroupEntry(new URL(groupEntryLink(entry)).hash);
      const contact = introductionContact(entry);
      const ticket = await introductionCommitment(contact);
      const successor = await readIntroductionContact(
        contact,
        room.groupId,
        anchor,
        ticket,
        parent,
      );
      const signed = await signGuestReply(guest, ticket, "guest answer");
      expect(await verifyGuestReply(successor.entry, ticket, signed)).toBe(
        "guest answer",
      );
      await expect(
        verifyGuestReply(successor.entry, ticket, signed + "?"),
      ).rejects.toThrow();
    },
    30000,
  );
}

test("a sponsored checkout keeps its proof, retry receipt and claim across capacity and an unanswered retry", async () => {
  const key = checkoutKey(),
    claim = checkoutKey(),
    seats = { host: checkoutKey(), guest: checkoutKey() };
  const bodies: {
    price: number;
    maxCharge: number;
    claim: string;
    work?: { challenge: string; nonce: string; retry?: string };
  }[] = [];
  const request = spyOn(globalThis, "fetch").mockImplementation((async (
    _url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    expect(new Headers(init?.headers).get("authorization")).toBe(
      "Bearer " + key,
    );
    const body = JSON.parse(String(init?.body));
    bodies.push(body);
    switch (bodies.length) {
      case 1:
        return Response.json(
          {
            code: "puzzle_required",
            challenge: "local-example",
            difficulty: 1,
            expiresAt: Date.now() + 30_000,
          },
          { status: 428 },
        );
      case 2:
        return Response.json(
          { code: "capacity", retry: "local-retry-receipt" },
          { status: 429, headers: { "retry-after": "1" } },
        );
      case 3:
        return new Response(null, { status: 503 });
      default:
        return Response.json({ price: 0, participants: seats });
    }
  }) as unknown as typeof globalThis.fetch);
  try {
    await expect(
      reserveHosted(key, 0, 0, AbortSignal.timeout(6000), claim),
    ).resolves.toEqual(seats);
    expect(bodies[0]).toEqual({ price: 0, maxCharge: 0, claim });
    expect(bodies[1].work).toEqual({
      challenge: "local-example",
      nonce: expect.stringMatching(/^[0-9a-f]{16}$/),
    });
    expect(bodies[2]).toEqual({
      ...bodies[0],
      work: { ...bodies[1].work!, retry: "local-retry-receipt" },
    });
    expect(bodies[3]).toEqual(bodies[2]);
  } finally {
    request.mockRestore();
  }
});
test("an operator can refresh an expired challenge within a bounded number of solves", async () => {
  let calls = 0;
  const request = spyOn(globalThis, "fetch").mockImplementation((async () =>
    Response.json(
      {
        error: "Fresh work required.",
        code: "puzzle_required",
        challenge: "refresh-" + ++calls,
        difficulty: 1,
        expiresAt: Date.now() + 30000,
      },
      { status: 428 },
    )) as unknown as typeof globalThis.fetch);
  try {
    await expect(
      reserveHosted(checkoutKey(), 0, 0, AbortSignal.timeout(6000)),
    ).rejects.toThrow("Fresh work required");
    expect(calls).toBe(4);
  } finally {
    request.mockRestore();
  }
});
test("checking hosted payment availability works with current and previous operators", async () => {
  let terms: object = { price: 1, paidEnabled: false };
  const request = spyOn(globalThis, "fetch").mockImplementation((async (
    url: RequestInfo | URL,
    init?: RequestInit,
  ) => {
    expect(new URL(String(url)).pathname).toBe("/service/terms");
    expect(new Headers(init?.headers).has("authorization")).toBe(false);
    expect(init?.credentials).toBe("omit");
    return Response.json(terms);
  }) as unknown as typeof globalThis.fetch);
  try {
    const signal = AbortSignal.timeout(2000);
    await expect(offersPaidIntroductions(signal)).resolves.toBe(false);
    terms = { price: 1 };
    await expect(offersPaidIntroductions(signal)).resolves.toBe(true);
    terms = { price: 1, paidEnabled: true };
    await expect(offersPaidIntroductions(signal)).resolves.toBe(true);
    terms = { price: 42 };
    await expect(offersPaidIntroductions(signal)).rejects.toThrow("different");
  } finally {
    request.mockRestore();
  }
});
