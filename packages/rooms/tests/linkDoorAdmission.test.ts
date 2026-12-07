/**
 * The door of an invitation link, end to end over fakes of the signaling
 * server: the same keeper, PIN session, exchange and admission check as the
 * words-and-PIN door, for a guest that holds the link.
 */
import "./support/environment";
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as envelopes from "../src/groupEnvelopes";
import {
  DoorAbsent,
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorSquatted,
  LinkTooOld,
} from "../src/connectionProblems";
import {
  admitThroughCarrier,
  enterThroughDoor,
  serveKnock,
  type DoorInstance,
  type LinkAddress,
} from "../src/doorAdmission";
import { DoorKeeper, type DoorKeeperHost } from "../src/doorKeeper";
import { DoorRefusals } from "../src/doorSession";
import {
  DoorKnockEnded,
  newDoorSigningKey,
  type DoorSignaling,
} from "../src/doorSignaling";
import { signDoorFreshness } from "../src/doorFreshness";
import {
  introductionCommitment,
  introductionContact,
  newGroupEntry,
  protectGroupEntry,
  reusableGroupEntry,
  verifyGuestReply,
} from "../src/groupIntroduction";
import type { OperatorPair } from "../src/introductionOperators";
import { verifyAdmissionHead } from "../src/linkAdmission";
import { deriveLinkDoor, type LinkDoor } from "../src/linkDoor";
import {
  authorizeRollingJoin,
  rollingHandoff,
  rollingInvitation,
} from "../src/rollingGroupMembership";
import { joinByLink, type LinkArrival } from "../src/roomEntry";
import type { DynamicGroup } from "../src/dynamicGroupTransport";
import { FakeDoorServers, knockPair } from "./support/doorFakes";
import { noSeat, Room } from "./support/doorRoom";
import { member, randomHex } from "./support/rollingGroup";
import { BASE64URL } from "@p2party/protocol";

const operator = "ed25519." + "A".repeat(43);
const pair: OperatorPair = [
  {
    name: "One",
    origin: "https://one.test",
    store: "https://store.one.test",
    key: operator,
  },
  {
    name: "Two",
    origin: "https://two.test",
    store: "https://store.two.test",
    key: "ed25519." + "B".repeat(43),
  },
];
const instance = (origin: string, key: string): DoorInstance => ({
  origin,
  operator: { key, name: key },
  roles: { signal: { url: `wss://${new URL(origin).host}/ws` } },
});
/** The link operator's signal instance, and another operator's. */
const own = instance("https://signal.one.test", operator);
const foreign = instance("https://signal.other.test", "ed25519.other");
const directory = [foreign, own];

type Linked = {
  room: Room;
  entry: LinkAddress;
  ticket: string;
  door: LinkDoor;
};
/** A room whose coordinator made an invitation link, and the link's door
 * as both ends derive it. */
async function linked(
  size = 1,
  reusable = false,
  service: LinkAddress["service"] = { kind: "operators", operators: pair },
): Promise<Linked> {
  const room = await Room.sized(size);
  const entry = (await protectGroupEntry(
    {
      ...newGroupEntry(room.view.roomId, room.view.host, false),
      service,
    },
    room.view.anchor,
    room.view.head,
    undefined,
    reusable,
  )) as LinkAddress;
  const ticket = await introductionCommitment(introductionContact(entry));
  await room.certify(await rollingInvitation(room.view, ticket, reusable));
  expect(room.view.invitation).toBe(ticket);
  return {
    room,
    entry,
    ticket,
    door: await deriveLinkDoor(entry.secret, entry.coordinator),
  };
}
/** The coordinator's side of an arrival at the link's door, as the
 * transport runs it (admitAtLinkDoor). */
const admit =
  ({ room, entry, ticket }: Linked): DoorKeeperHost["admit"] =>
  (request, carrier, knockId, signal) =>
    admitThroughCarrier(carrier, request, {
      group: room.group,
      module: envelopes,
      anchor: room.view.anchor,
      coordinator: room.view.host,
      signer: room.devices.get(room.view.host)!.signer,
      knockId,
      link: {
        ticket,
        reusable: reusableGroupEntry(entry),
        verify: (answer) => verifyGuestReply(entry, ticket, answer),
      },
      proof: room.proof,
      wasmBinary,
      signal,
    });
/** A door socket whose knocks at the link's locator reach its holder, and
 * find nobody anywhere else. `seen` gets every frame the server relays. */
function sockets(
  link: Linked,
  options: {
    seen?: Record<string, unknown>[];
    /** What the holder presents instead of the link's own door. */
    holding?: Partial<Pick<LinkDoor, "record" | "doorKey">>;
    knocks?: string[];
  } = {},
) {
  return async (_url: string, origin: string) =>
    ({
      loginKey: crypto.getRandomValues(new Uint8Array(32)),
      knock(locator: string) {
        options.knocks?.push(origin);
        const knocked = knockPair(locator, (frame) =>
          options.seen?.push(frame),
        );
        if (origin !== own.origin || locator !== link.door.keys.locator) {
          setTimeout(() =>
            knocked.arrival.finish(new DoorKnockEnded("absent")),
          );
          return knocked.arrival;
        }
        void serveKnock(
          knocked.holder,
          {
            loginKey: crypto.getRandomValues(new Uint8Array(32)),
          } as unknown as DoorSignaling,
          {
            wasmBinary,
            origin,
            pin: link.door.keys.pin,
            anchor: link.room.view.anchor,
            door: options.holding?.record ?? link.door.record,
            doorKey: options.holding?.doorKey ?? link.door.doorKey,
            coordinator: () => link.room.host(),
            refusals: new DoorRefusals(),
            admit: admit(link),
          },
        );
        return knocked.arrival;
      },
      disconnect() {},
    }) as unknown as DoorSignaling;
}

const enter = (
  link: Linked,
  arrival: Awaited<ReturnType<Room["arrival"]>>,
  options: Parameters<typeof sockets>[1] & {
    entry?: LinkAddress;
    steps?: string[];
    seat?: Parameters<typeof enterThroughDoor>[0]["seat"];
  } = {},
) =>
  enterThroughDoor({
    wasmBinary,
    link: options.entry ?? link.entry,
    instances: directory,
    group: async (_invite, _origin, keys) => {
      // A link's door has no words: nothing to hold later.
      expect(keys).toBeUndefined();
      return arrival.group;
    },
    seatFor: noSeat,
    seat: options.seat,
    connect: sockets(link, options),
    signal: AbortSignal.timeout(30_000),
    patienceMs: 0,
    retryMs: 1,
    busyMs: 1,
    onStep: (step) => options.steps?.push(step),
  });

describe("a guest joins through its link's door", () => {
  test("a member returns through a reusable link to the seat it already held", async () => {
    const link = await linked(1, true);
    const guest = await link.room.join("Returning");
    const stored = link.room.view;
    const arrival = await link.room.arrival("Returning", { guest, stored });
    const knocks: string[] = [];
    const result = await enter(link, arrival, {
      seat: { identity: guest.card.identity, view: stored },
      knocks,
    });
    expect(result.origin).toBe(own.origin);
    expect(knocks).toEqual([own.origin]);
    expect(link.room.view.head).toBe(stored.head);
    expect(link.room.view.members).toHaveLength(2);
  });

  test("with nothing typed: the link is the address, the secret and the proof", async () => {
    const link = await linked();
    const { room, door, entry, ticket } = link;
    const arrival = await room.arrival("Guest");
    const seen: Record<string, unknown>[] = [],
      knocks: string[] = [],
      steps: string[] = [];
    const started = performance.now();
    const entered = await enter(link, arrival, { seen, knocks, steps });
    // No Argon2id run on the way in: the whole entry is a PIN session and
    // one admission.
    expect(performance.now() - started).toBeLessThan(5000);
    expect(entered.origin).toBe(own.origin);
    expect(entered.keys).toBeUndefined();
    expect(entered.door).toEqual(door.record);
    expect(room.view.members).toContainEqual(arrival.guest.card);
    // Only the link operator's instance was asked, once.
    expect(knocks).toEqual([own.origin]);
    expect(steps).toEqual(["finding", "checking", "confirming"]);
    // The grant names no door, and the one-use link is spent with the seat.
    const add = room.chain.certificates.find(
      (c) =>
        c.proposal.type === "add" &&
        c.proposal.grant.member.identity === arrival.guest.card.identity,
    )!.proposal;
    expect(add.type === "add" && add.grant.door).toBeUndefined();
    expect(room.view.doorEntrants).not.toContain(arrival.guest.card.identity);
    expect(room.view).not.toHaveProperty("invitation");
    // What the signaling operator relayed says nothing of the room or of
    // the link's introduction: not the room, its anchor or head, a member,
    // the ticket, the link's key or secret, or the door's session secret.
    const relayed = JSON.stringify(seen);
    expect(seen.length).toBeGreaterThan(4);
    for (const secret of [
      room.view.roomId,
      room.view.anchor,
      room.view.head,
      room.founder.card.identity,
      room.founder.card.fingerprint,
      arrival.guest.card.identity,
      ticket,
      entry.key,
      entry.secret,
      entry.authority.verifier,
      door.keys.pin.toHex(),
      door.keys.pin.toBase64(BASE64URL),
    ])
      expect(relayed).not.toContain(secret);
    // And what it was told to find the door is derived for the door alone.
    for (const value of [door.keys.locator, door.keys.locatorCommitment])
      for (const other of [entry.key, entry.secret, ticket])
        expect(value).not.toContain(other);
  });

  test("a reusable link stays the room's, and its door admits the next guest too", async () => {
    const link = await linked(2, true);
    const { room, ticket } = link;
    for (const name of ["First", "Second"]) {
      const arrival = await room.arrival(name);
      await enter(link, arrival);
      expect(room.view.members).toContainEqual(arrival.guest.card);
      expect(room.view.invitation).toBe(ticket);
    }
    expect(room.view.members).toHaveLength(4);
  });

  test("a guest that cannot prove it holds the link is not admitted", async () => {
    const link = await linked();
    const { room, entry } = link;
    const arrival = await room.arrival("Guest");
    // The same address and door, with another link's signing seed.
    const other = (await linked()).entry;
    const forged = {
      ...entry,
      authority: { ...entry.authority, seed: other.authority.seed },
    };
    await expect(enter(link, arrival, { entry: forged })).rejects.toThrow();
    expect(room.view.members).toHaveLength(1);
    expect(room.view.arriving).toBeUndefined();
    // Without the seed nothing is even sent.
    const bare = { ...entry, authority: { ...entry.authority } };
    delete bare.authority.seed;
    await expect(enter(link, arrival, { entry: bare })).rejects.toThrow(
      "Open the full invitation",
    );
  });

  test("another link, or a link the room replaced, finds no door", async () => {
    const link = await linked();
    const { room } = link;
    const arrival = await room.arrival("Guest");
    const knocks: string[] = [];
    // A link of another room: its door is at another locator.
    const stranger = (await linked()).entry;
    await expect(
      enter(link, arrival, { entry: stranger, knocks }),
    ).rejects.toBeInstanceOf(DoorAbsent);
    // It asked the link operator's instance only.
    expect(knocks).toEqual([own.origin]);
    expect(arrival.seen.answered).toBe(0);
  });

  test("a holder that presents another record than the link's is a squat", async () => {
    const link = await linked();
    const { room, door } = link;
    const arrival = await room.arrival("Guest");
    // Someone with the link holds its door and names itself in the hello.
    const squatter = await member("Squatter");
    await expect(
      enter(link, arrival, {
        holding: { record: { ...door.record, by: squatter.card.identity } },
      }),
    ).rejects.toBeInstanceOf(DoorSquatted);
    // Or holds the locator under a key of its own.
    const key = await newDoorSigningKey();
    await expect(
      enter(link, arrival, {
        holding: {
          record: {
            ...door.record,
            doorKey: key.publicKey.toBase64(BASE64URL),
          },
          doorKey: key,
        },
      }),
    ).rejects.toBeInstanceOf(DoorSquatted);
    expect(arrival.seen.answered).toBe(0);
    expect(room.view.members).toHaveLength(1);
  });

  test("a successor coordinator is proven from the link's head", async () => {
    const link = await linked(3);
    const { room, entry } = link;
    const founder = room.view.host;
    const successor = room.view.members.find((m) => m.identity !== founder)!;
    // The coordinator that made the link drops out; the room elects another.
    await room.certify(
      await rollingHandoff(room.view, successor.identity, true),
      (id) =>
        id === founder ? { selfDeparture: true } : { hostDisconnected: true },
      [founder],
    );
    expect(room.view.host).toBe(successor.identity);
    expect(room.view.invitation).toBe(link.ticket);
    expect(entry.coordinator).toBe(founder);
    const arrival = await room.arrival("Guest");
    await enter(link, arrival);
    expect(room.view.members).toContainEqual(arrival.guest.card);
    // The same arrival, shown no proof of the successor, sends nothing.
    const late = await room.arrival("Late");
    const proof = room.proof;
    room.proof = async () => undefined;
    await expect(enter(link, late)).rejects.toBeInstanceOf(LinkTooOld);
    expect(late.seen.answered).toBe(0);
    room.proof = proof;
  });
});

describe("the coordinator holds its link's door", () => {
  /** A keeper for the link's door, with the host the transport gives it. */
  function keeper(link: Linked, servers: FakeDoorServers, notices: string[]) {
    const { room, ticket, door } = link;
    room.connect = (url) =>
      servers.connect(
        url,
        directory.find((i) => url.includes(new URL(i.origin).host))!.origin,
      );
    const self = room.view.host;
    return new DoorKeeper({
      self,
      module: envelopes,
      wasmBinary,
      view: () => room.view,
      door: () =>
        room.view.invitation === ticket && room.view.host === self
          ? { record: door.record, holders: [self] }
          : undefined,
      reachable: () => false,
      secrets: () => ({
        epoch: door.record.epoch,
        keys: door.keys,
        doorKey: door.doorKey,
      }),
      // As the transport: only the link operator's signal instances.
      instances: async () =>
        directory.filter((i) => i.operator.key === operator),
      connect: (url) => room.connect(url),
      admit: admit(link),
      announce: () => {},
      pass: () => {},
      contacted: () => {},
      notice: (notice) => notices.push(notice),
      changed: () => {},
    });
  }
  const settle = async (check: () => boolean, ms = 6000) => {
    const until = Date.now() + ms;
    while (!check() && Date.now() < until)
      await new Promise((resolve) => setTimeout(resolve, 20));
    expect(check()).toBe(true);
  };

  test("at the link operator's instance, while the link is the room's", async () => {
    const link = await linked(2);
    const { room, door } = link;
    const servers = new FakeDoorServers(),
      notices: string[] = [];
    const held = keeper(link, servers, notices);
    await held.evaluate();
    expect(held.held?.origin).toBe(own.origin);
    expect(new Set(servers.opens)).toEqual(new Set([own.origin]));
    const at = own.origin + door.keys.locator;
    expect(servers.doors.get(at)?.key).toBe(
      door.doorKey.publicKey.toBase64(BASE64URL),
    );
    // The room replaces the link: the door of the old one closes at once.
    await room.certify(await rollingInvitation(room.view, randomHex(64), true));
    await held.evaluate();
    expect(held.held).toBeUndefined();
    expect(servers.doors.has(at)).toBe(false);
    expect(notices).toEqual([]);
    held.close();
  });

  test("and lets it go with the coordinator's seat", async () => {
    const link = await linked(3);
    const { room, door } = link;
    const servers = new FakeDoorServers();
    const held = keeper(link, servers, []);
    await held.evaluate();
    expect(held.held?.origin).toBe(own.origin);
    const founder = room.view.host;
    const successor = room.view.members.find((m) => m.identity !== founder)!;
    await room.certify(
      await rollingHandoff(room.view, successor.identity, true),
      (id) =>
        id === founder ? { selfDeparture: true } : { hostDisconnected: true },
      [founder],
    );
    await held.evaluate();
    expect(held.held).toBeUndefined();
    expect(servers.doors.has(own.origin + door.keys.locator)).toBe(false);
    held.close();
  });

  test("someone else that holds the link's door is noticed, under its key or another", async () => {
    for (const mine of [false, true]) {
      const link = await linked();
      const { door } = link;
      const servers = new FakeDoorServers(),
        notices: string[] = [];
      const held = keeper(link, servers, notices);
      await held.evaluate();
      expect(held.held?.origin).toBe(own.origin);
      const key = mine
        ? door.doorKey.publicKey.toBase64(BASE64URL)
        : (await newDoorSigningKey()).publicKey.toBase64(BASE64URL);
      // Taken with replace, by nobody the room knows.
      servers.take(own.origin, door.keys.locator, key);
      await settle(() => notices.includes("squatted"), 12_000);
      expect(held.held).toBeUndefined();
      held.close();
    }
  }, 30_000);
});

describe("the one admission check, for a link's door and for a seat already held", () => {
  /** A guest's view of the head it is offered, with what the coordinator
   * sends for it. */
  async function offered(link: Linked) {
    const { room } = link;
    const guest = await member("Guest");
    const host = room.devices.get(room.view.host)!;
    return {
      guest,
      grant: await authorizeRollingJoin(room.view, guest.card, host.signer),
      head: {
        verified: room.view,
        roomId: room.view.roomId,
        head: room.view.head,
        peer: room.host(),
        returning: false,
      },
      fresh: await room.fresh(),
    };
  }
  test("a link's door needs the link's ticket at the head and the members' word that the head is current", async () => {
    const link = await linked(3);
    const { room, entry, ticket } = link;
    const { grant, head, fresh } = await offered(link);
    const mine = { ticket, parent: entry.authority.parent };
    const check = (over: Partial<Parameters<typeof verifyAdmissionHead>[0]>) =>
      verifyAdmissionHead({
        ...head,
        grant,
        door: { link: true },
        ticket: mine,
        fresh,
        ...over,
      });
    await check({});
    // Nobody signed that the head is current, or too few did, or long ago.
    await expect(check({ fresh: undefined })).rejects.toBeInstanceOf(
      DoorNotCurrent,
    );
    await expect(check({ fresh: fresh!.slice(0, 1) })).rejects.toBeInstanceOf(
      DoorNotCurrent,
    );
    const old = await Promise.all(
      [...room.devices.values()].map((d) =>
        signDoorFreshness(room.view, d.signer, Date.now() - 10 * 60_000),
      ),
    );
    await expect(check({ fresh: old })).rejects.toBeInstanceOf(DoorNotCurrent);
    // The head certifies another link, or the arrival names none.
    await expect(
      check({ ticket: { ...mine, ticket: randomHex(64) } }),
    ).rejects.toBeInstanceOf(LinkTooOld);
    await expect(
      check({ ticket: { ...mine, parent: randomHex(64) } }),
    ).rejects.toBeInstanceOf(LinkTooOld);
    await expect(check({ ticket: undefined })).rejects.toBeInstanceOf(
      LinkTooOld,
    );
    // A grant through the link's door names no door of the room.
    await expect(
      check({ grant: { door: room.view.door!.epoch } }),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    // The other end of the link is not the head's coordinator.
    const other = room.view.members.find((m) => m.identity !== room.view.host)!;
    await expect(check({ peer: other })).rejects.toBeInstanceOf(DoorSquatted);
    await expect(check({ head: randomHex(64) })).rejects.toBeInstanceOf(
      DoorSquatted,
    );
  });

  test("a browser granted nothing must already hold a seat at the head", async () => {
    const link = await linked(2);
    const { room, entry, ticket } = link;
    const mine = { ticket, parent: entry.authority.parent };
    // Added and never seated: the room keeps the seat, and the link.
    const silent = await member("Never learns");
    room.unseated.add(silent.card.identity);
    await room.join("", silent);
    expect(room.view.arriving).toEqual([silent.card]);
    expect(room.view.invitationGuest).toBe(silent.card.identity);
    const head = {
      verified: room.view,
      roomId: room.view.roomId,
      head: room.view.head,
      peer: room.host(),
      returning: false,
      ticket: mine,
    };
    const fresh = await room.fresh();
    // By the introduction, and by the link's door.
    await verifyAdmissionHead({ ...head, seat: silent.card });
    await verifyAdmissionHead({
      ...head,
      seat: silent.card,
      door: { link: true },
      fresh,
    });
    // A seated member that lost what it knew: the same.
    const seated = room.view.members.at(-1)!;
    await verifyAdmissionHead({ ...head, seat: seated });
    // Nothing granted and no seat: not this browser's room.
    const stranger = await member("Stranger");
    for (const seat of [
      undefined,
      stranger.card,
      { ...silent.card, fingerprint: stranger.card.fingerprint },
    ])
      await expect(
        verifyAdmissionHead({ ...head, seat }),
      ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // A seat does not excuse a door from showing the head is current.
    await expect(
      verifyAdmissionHead({ ...head, seat: silent.card, door: { link: true } }),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
  });
});

describe("join by link: one entry, two ways in", () => {
  /** A guest's room for joinByLink, over the fake room's arrival. `busy`:
   * the room is already certifying this browser over the introduction. */
  async function guestRoom(link: Linked, busy = false) {
    const arrival = await link.room.arrival("Guest");
    const calls = { abandoned: 0, entered: [] as string[], closed: 0 };
    const group = {
      ...arrival.group,
      abandonInvite: () => {
        calls.abandoned++;
        return !busy;
      },
      enteredThrough: (origin: string) => calls.entered.push(origin),
      close: () => calls.closed++,
    } as unknown as DynamicGroup;
    return { arrival, group, calls };
  }
  const join = (
    link: Linked,
    group: DynamicGroup,
    introduce: NonNullable<LinkArrival["introduce"]>,
    options: Partial<LinkArrival> & { knocks?: string[] } = {},
  ) =>
    joinByLink({
      entry: link.entry,
      room: async () => group,
      seat: noSeat,
      instances: directory,
      connect: sockets(link, { knocks: options.knocks }),
      lookup: false,
      signal: AbortSignal.timeout(30_000),
      patienceMs: 20_000,
      introduce,
      ...options,
    });

  test("the introduction admits first: its door is never asked", async () => {
    const link = await linked();
    const { group, calls } = await guestRoom(link);
    const knocks: string[] = [];
    const joined = await join(
      link,
      group,
      () => new Promise((resolve) => setTimeout(resolve, 10)),
      { privateMs: 2000, knocks },
    );
    expect(joined.path).toBe("introduction");
    expect(knocks).toEqual([]);
    // R1: the introduction reached the link's operator.
    expect(calls.entered).toEqual([own.origin]);
  });

  test("stores that refuse: the link's door at once, with nothing asked", async () => {
    const link = await linked();
    const { arrival, group, calls } = await guestRoom(link);
    const steps: string[] = [];
    const started = performance.now();
    const joined = await join(
      link,
      group,
      () => Promise.reject(new Error("The store refused.")),
      { privateMs: 60_000, onStep: (step) => steps.push(step) },
    );
    expect(performance.now() - started).toBeLessThan(10_000);
    expect(joined).toMatchObject({ path: "link-door", origin: own.origin });
    expect(calls.abandoned).toBe(1);
    expect(link.room.view.members).toContainEqual(arrival.guest.card);
    expect(steps).toEqual(["finding", "checking", "confirming"]);
  });

  test("stores at an origin with no signal role: the door is the operator's signal origin", async () => {
    // As production lists them: the link's stores at one origin with no
    // signal role, the operator's signaling at another, one key for both.
    const stores = "https://stores.one.test";
    const link = await linked(1, false, {
      kind: "custom",
      origins: [stores, "https://stores.two.test"],
      windowMs: 60_000,
    });
    const { arrival, group, calls } = await guestRoom(link);
    const knocks: string[] = [];
    const joined = await join(
      link,
      group,
      () => Promise.reject(new Error("The store refused.")),
      {
        privateMs: 60_000,
        knocks,
        instances: [
          foreign,
          {
            origin: stores,
            operator: { key: operator, name: "p2party" },
            roles: {},
          },
          own,
        ],
      },
    );
    expect(joined).toMatchObject({ path: "link-door", origin: own.origin });
    expect(knocks).toEqual([own.origin]);
    expect(link.room.view.members).toContainEqual(arrival.guest.card);
    // R1: the operator's signal origin, by the link and by its door.
    expect(new Set(calls.entered)).toEqual(new Set([own.origin]));
  });

  test("stores that never answer: the door after the head start, and the introduction stops", async () => {
    const link = await linked();
    const { group } = await guestRoom(link);
    let stopped: unknown;
    const started = performance.now();
    const joined = await join(
      link,
      group,
      ({ signal }) =>
        new Promise((_resolve, reject) =>
          signal.addEventListener("abort", () => {
            stopped = signal.reason;
            reject(signal.reason as Error);
          }),
        ),
      { privateMs: 300 },
    );
    expect(performance.now() - started).toBeGreaterThanOrEqual(300);
    expect(joined.path).toBe("link-door");
    expect(String(stopped)).toContain("took its link's door");
  });

  test("both ways at once: an introduction being certified wins, and the door admits nobody", async () => {
    const link = await linked();
    // The room is certifying this browser over its introduction: the door
    // cannot drop that invitation, and offers nothing.
    const { arrival, group, calls } = await guestRoom(link, true);
    const knocks: string[] = [];
    let finish!: () => void;
    const joined = join(
      link,
      group,
      () =>
        new Promise<void>((resolve) => {
          finish = resolve;
        }),
      { privateMs: 0, knocks },
    );
    // The door was asked and refused to take over.
    for (let i = 0; i < 200 && !calls.abandoned; i++)
      await new Promise((resolve) => setTimeout(resolve, 10));
    expect(calls.abandoned).toBeGreaterThan(0);
    finish();
    expect((await joined).path).toBe("introduction");
    // The door answered no offer: the room never added this browser
    // through it.
    expect(arrival.seen.answered).toBe(0);
    expect(link.room.view.members).not.toContainEqual(arrival.guest.card);
    expect(knocks.length).toBeGreaterThan(0);
  });
});
