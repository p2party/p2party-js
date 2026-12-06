/**
 * The SDK's fixes for the independent review of the words-and-PIN door
 * (research/reports/2026-12-05-door-security-review). Each describe names
 * the finding it covers.
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as sdk from "../../src/entries/session";
import * as envelopes from "../../src/rooms/groupEnvelopes";
import {
  authorizeRollingJoin,
  doorHolders,
  nextDoor,
  rollingDeparture,
  rollingDoor,
  signDoorConsent,
} from "../../src/rooms/rollingGroupMembership";
import {
  enterThroughDoor,
  LinkCarrier,
  LINK_CARRIER_RECORDS,
  type DoorInstance,
} from "../../src/rooms/doorAdmission";
import { DoorSquatted } from "../../src/rooms/connectionProblems";
import {
  DoorFreshnessBook,
  signDoorFreshness,
  verifyDoorFreshness,
} from "../../src/rooms/doorFreshness";
import { verifyAdmissionHead } from "../../src/rooms/linkAdmission";
import {
  BASE64URL,
  DoorKnockEnded,
  DoorSignaling,
  fromBase64Url,
  newDoorSigningKey,
} from "../../src/rooms/doorSignaling";
import {
  doorRank,
  iceUrlHost,
  operatorHosts,
} from "../../src/rooms/doorKeeper";
import { DoorNotCurrent } from "../../src/rooms/connectionProblems";
import { FakeDoorServers } from "./support/doorFakes";
import { noSeat, Room } from "./support/doorRoom";
import { member, randomHex } from "./support/rollingGroup";

const instance = (origin: string): DoorInstance => ({
  origin,
  operator: { key: "ed25519." + origin, name: origin },
  roles: { signal: { url: "wss://" + new URL(origin).host + "/ws" } },
});
const origins = ["https://a.test", "https://b.test", "https://c.test"];
const until = async (check: () => boolean, ms = 8000) => {
  const deadline = Date.now() + ms;
  while (!check()) {
    if (Date.now() > deadline) throw Error("timed out");
    await Bun.sleep(10);
  }
};
const otherKey = () =>
  crypto.getRandomValues(new Uint8Array(32)).toBase64(BASE64URL);
/** The directory ranked for this room's locator, best first. */
const ranked = (room: Room) =>
  sdk
    .pickForRoom(
      origins.map(instance),
      "signal",
      Buffer.from(room.words.locator, "hex"),
    )
    .map((i) => i.origin);

describe("finding 1: a door taken under another key is a squat at once", () => {
  test("doorReplaced naming another key: notice now, no 30 s wait", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    room.connect = (url) =>
      servers.connect(
        url,
        url.includes("a.test")
          ? origins[0]
          : url.includes("b.test")
            ? origins[1]
            : origins[2],
      );
    const notices: string[] = [];
    const keeper = room.keeper(
      room.founder.card.identity,
      [instance(origins[0])],
      { notices },
    );
    await keeper.evaluate();
    expect(keeper.held?.origin).toBe(origins[0]);
    // At UTC midnight a squatter's key takes the new day's tag.
    const started = Date.now();
    servers.take(origins[0], room.words.locator, otherKey());
    await until(() => notices.includes("squatted"));
    expect(Date.now() - started).toBeLessThan(1000);
    expect(keeper.held).toBeUndefined();
    // It stands aside: no attempt to take the door back.
    const opens = servers.opens.length;
    await keeper.evaluate();
    expect(servers.opens.length).toBe(opens);
    keeper.close();
  });

  test("a held door under another key is a squat too", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    room.connect = (url) => servers.connect(url, origins[0]);
    servers.take(origins[0], room.words.locator, otherKey());
    const notices: string[] = [];
    const keeper = room.keeper(
      room.founder.card.identity,
      [instance(origins[0])],
      {
        notices,
      },
    );
    await keeper.evaluate();
    expect(notices).toEqual(["squatted"]);
    expect(keeper.held).toBeUndefined();
    keeper.close();
  });
});

describe("finding 3: an unasked replacement under the certified key", () => {
  test("followed by a held door nobody in the room announced: a squat, not a retry", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    room.connect = (url) => servers.connect(url, origins[0]);
    const notices: string[] = [];
    const keeper = room.keeper(
      room.founder.card.identity,
      [instance(origins[0])],
      {
        notices,
      },
    );
    await keeper.evaluate();
    expect(keeper.held).toBeDefined();
    // Someone that kept the door key (a removed member) takes it with replace.
    servers.take(
      origins[0],
      room.words.locator,
      room.doorKey.publicKey.toBase64(BASE64URL),
    );
    await until(() => notices.includes("squatted"), 8000);
    expect(keeper.held).toBeUndefined();
    // A handful of opens, never a loop.
    expect(servers.opens.length).toBeLessThan(4);
    keeper.close();
  });

  test("a replacement this holder asked for with door-pass is a handoff", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    room.connect = (url) => servers.connect(url, origins[0]);
    // An entrant that consented to hold the door.
    const arrival = await room.arrival("Entrant");
    await room.admit(arrival);
    const entrant = arrival.guest.card.identity;
    expect(doorHolders(room.view)).toContain(entrant);
    const passes: string[] = [];
    const notices: string[] = [];
    const keeper = room.keeper(
      room.founder.card.identity,
      [instance(origins[0])],
      {
        notices,
        pass: (to) => passes.push(to),
      },
    );
    // Hold the door first as if the founder ranked first, then leave.
    const founderFirst =
      (await doorRank(
        room.view.anchor,
        room.view.door!.epoch,
        room.founder.card.identity,
      )) < (await doorRank(room.view.anchor, room.view.door!.epoch, entrant));
    if (!founderFirst) {
      // The entrant ranks first: the founder passes to it at once.
      await keeper.evaluate();
      expect(passes).toEqual([]);
      keeper.close();
      return;
    }
    await keeper.evaluate();
    expect(keeper.held).toBeDefined();
    await keeper.leave();
    expect(passes).toEqual([entrant]);
    servers.take(
      origins[0],
      room.words.locator,
      room.doorKey.publicKey.toBase64(BASE64URL),
    );
    await Bun.sleep(3500);
    expect(notices).toEqual([]);
    keeper.close();
  }, 60_000);
});

describe("finding 2: squatters at lower ranks", () => {
  test("an arrival asks a busy rank again and never falls to the rank below", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    const order = ranked(room);
    servers.answer.set(order[0], () => "busy-server");
    servers.answer.set(order[1], () => "gone");
    const arrival = await room.arrival("Arrival");
    const entry = enterThroughDoor({
      sdk,
      module: envelopes,
      wasmBinary,
      name: room.words.name,
      pin: room.words.words,
      instances: origins.map(instance),
      group: async () => arrival.group,
      seatFor: noSeat,
      connect: (_url, origin) => servers.connect(_url, origin),
      signal: AbortSignal.timeout(30_000),
      patienceMs: 400,
      busyMs: 20,
      retryMs: 1,
    });
    await expect(entry).rejects.toBeInstanceOf(DoorKnockEnded);
    expect(servers.knocks.length).toBeGreaterThan(2);
    expect(new Set(servers.knocks)).toEqual(new Set([order[0]]));
  });

  test("answers from two ranks are a squat, reported to the page", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    const order = ranked(room);
    let first = true;
    // Rank 0 answers once, then says nobody is there; rank 1 answers.
    servers.answer.set(order[0], () => {
      const was = first;
      first = false;
      return was ? "busy-server" : "absent";
    });
    servers.answer.set(order[1], () => "busy-server");
    const arrival = await room.arrival("Arrival");
    await expect(
      enterThroughDoor({
        sdk,
        module: envelopes,
        wasmBinary,
        name: room.words.name,
        pin: room.words.words,
        instances: origins.map(instance),
        group: async () => arrival.group,
        seatFor: noSeat,
        connect: (_url, origin) => servers.connect(_url, origin),
        signal: AbortSignal.timeout(30_000),
        patienceMs: 5000,
        busyMs: 20,
        retryMs: 1,
      }),
    ).rejects.toBeInstanceOf(DoorSquatted);
  });

  test("absent ranks are passed, and nobody anywhere is DoorAbsent", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    const arrival = await room.arrival("Arrival");
    await expect(
      enterThroughDoor({
        sdk,
        module: envelopes,
        wasmBinary,
        name: room.words.name,
        pin: room.words.words,
        instances: origins.map(instance),
        group: async () => arrival.group,
        seatFor: noSeat,
        connect: (_url, origin) => servers.connect(_url, origin),
        signal: AbortSignal.timeout(30_000),
        patienceMs: 0,
        retryMs: 1,
      }),
    ).rejects.toMatchObject({ name: "DoorAbsent" });
    expect(servers.knocks).toEqual(ranked(room));
  });

  test("a holder's probe finds a squatter at a lower rank", async () => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    const order = ranked(room);
    room.connect = (url) =>
      servers.connect(
        url,
        origins.find((o) => url.includes(new URL(o).host))!,
      );
    servers.take(order[1], room.words.locator, otherKey());
    const notices: string[] = [];
    const keeper = room.keeper(
      room.founder.card.identity,
      origins.map(instance),
      {
        notices,
      },
    );
    await keeper.evaluate();
    expect(keeper.held?.origin).toBe(order[0]);
    // The first look at the other ranks comes two seconds after opening.
    await until(() => notices.includes("squatted"), 5000);
    expect(keeper.held).toBeUndefined();
    // Rank 2 was free: the probe opened it and closed it again at once.
    expect(servers.doors.has(order[2] + room.words.locator)).toBe(false);
    keeper.close();
  });
});

describe("a doorOpen that gets no answer", () => {
  const keeperAt = async (silent: number) => {
    const room = await Room.create();
    const servers = new FakeDoorServers();
    const order = ranked(room);
    room.connect = (url) =>
      servers.connect(
        url,
        origins.find((o) => url.includes(new URL(o).host))!,
      );
    servers.unanswered.set(order[0], silent);
    const keeper = room.keeper(
      room.founder.card.identity,
      origins.map(instance),
    );
    return { room, servers, order, keeper };
  };
  test("is asked again at the same instance, on a new socket", async () => {
    const { servers, order, keeper } = await keeperAt(2);
    // Before the timeout existed this never returned.
    await keeper.evaluate();
    expect(keeper.held).toBeUndefined();
    await until(() => !!keeper.held, 6000);
    expect(keeper.held?.origin).toBe(order[0]);
    expect(servers.opens.slice(0, 3)).toEqual([order[0], order[0], order[0]]);
    keeper.close();
  });
  test("three times in a row: that instance is down, the next rank holds the door", async () => {
    const { servers, order, keeper } = await keeperAt(3);
    await keeper.evaluate();
    await until(() => !!keeper.held, 8000);
    expect(keeper.held?.origin).toBe(order[1]);
    expect(servers.opens.filter((o) => o === order[0]).length).toBe(3);
    keeper.close();
  });
  test("a request on a door socket ends when the server stays silent", async () => {
    // A server that logs a socket in and then answers nothing.
    const sent: Record<string, unknown>[] = [];
    const socket = await DoorSignaling.connect("wss://silent.test/ws", {
      requestMs: 60,
      webSocket: () => {
        const ws = {
          onmessage: undefined as ((e: { data: string }) => void) | undefined,
          onclose: undefined as unknown,
          onerror: undefined as unknown,
          send(data: string) {
            const frame = JSON.parse(data) as Record<string, unknown>;
            sent.push(frame);
            if (frame.type === "challenge")
              queueMicrotask(() =>
                ws.onmessage?.({
                  data: JSON.stringify({
                    type: "challenge",
                    protocolVersion: 8,
                    peerId: "peer",
                    challengeId: "generation",
                  }),
                }),
              );
          },
          close() {},
        };
        setTimeout(() =>
          ws.onmessage?.({
            data: JSON.stringify({
              type: "authChallenge",
              protocolVersion: 8,
              challenge: "ab".repeat(32),
            }),
          }),
        );
        return ws as unknown as WebSocket;
      },
    });
    const started = Date.now();
    await expect(
      socket.open("cd".repeat(64), await newDoorSigningKey()),
    ).rejects.toThrow("did not answer");
    expect(Date.now() - started).toBeLessThan(2000);
    expect(sent.at(-1)?.type).toBe("doorOpen");
    await expect(socket.close("cd".repeat(64))).rejects.toThrow(
      "did not answer",
    );
    socket.disconnect();
  });
});

describe("finding 3: a member that leaves for good makes the door stale", () => {
  async function departed() {
    const room = await Room.create();
    const certify = room.certify.bind(room);
    // Two members admitted by link (no door), one of whom leaves.
    const extras = [await room.join("Extra 1"), await room.join("Extra 2")];
    const extra = extras[1];
    const leaving = extra.card.identity;
    const evidence = (id: string) =>
      id === leaving
        ? { selfDeparture: true }
        : { disconnectedMember: leaving };
    return { room, extra, certify, evidence };
  }

  test("a pause keeps the door; a removal makes it stale until new words", async () => {
    const { room, extra, certify } = await departed();
    room.devices.delete(extra.card.identity);
    await certify(
      await rollingDeparture(room.view, extra.card.identity, true),
      () => ({
        disconnectedMember: extra.card.identity,
      }),
    );
    expect(room.view.doorStale).toBeUndefined();
    const fresh = await departed();
    const before = await fresh.room.fresh();
    await fresh.certify(
      await rollingDeparture(fresh.room.view, fresh.extra.card.identity),
      fresh.evidence,
    );
    expect(fresh.room.view.doorStale).toBe(true);
    // Nobody signs a head whose door is stale, the coordinator keeps no
    // signature for it, and a newcomer accepts none, not even the ones
    // members made for the head before it.
    const stale = fresh.room.view;
    await expect(
      signDoorFreshness(stale, fresh.room.founder.signer),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    const book = new DoorFreshnessBook();
    expect(await book.add(stale, before![0])).toBe(false);
    expect(book.attestation(stale)).toBeUndefined();
    await expect(verifyDoorFreshness(stale, before)).rejects.toBeInstanceOf(
      DoorNotCurrent,
    );
    // No admission through the stale door: the grant itself is refused.
    const late = await member("Late");
    await expect(
      authorizeRollingJoin(
        fresh.room.view,
        late.card,
        fresh.room.founder.signer,
        fresh.room.view.door!.epoch,
      ),
    ).rejects.toThrow("door is not open");
    // A keeper closes a stale door and never opens it.
    const servers = new FakeDoorServers();
    fresh.room.connect = (url) => servers.connect(url, origins[0]);
    const keeper = fresh.room.keeper(fresh.room.founder.card.identity, [
      instance(origins[0]),
    ]);
    await keeper.evaluate();
    expect(servers.opens).toEqual([]);
    keeper.close();
    // New words and a new key clear it.
    const fields = {
      state: "on" as const,
      locatorCommitment: randomHex(64),
      doorKey: otherKey(),
      by: fresh.room.founder.card.identity,
    };
    await fresh.certify(
      await rollingDoor(
        fresh.room.view,
        fields,
        await signDoorConsent(
          fresh.room.view,
          nextDoor(fresh.room.view, fields),
          fresh.room.founder.signer,
        ),
      ),
    );
    expect(fresh.room.view.doorStale).toBeUndefined();
    // The new door's head is signed again; an arrival that knocked with the
    // old words finds another door at that head.
    const rotated = fresh.room.view;
    const signatures = await fresh.room.fresh();
    await verifyDoorFreshness(rotated, signatures);
    const at = {
      verified: rotated,
      roomId: rotated.roomId,
      head: rotated.head,
      peer: fresh.room.host(),
      grant: { door: rotated.door!.epoch },
      returning: false,
      fresh: signatures,
    };
    await verifyAdmissionHead({
      ...at,
      door: {
        locatorCommitment: rotated.door!.locatorCommitment!,
        doorKey: rotated.door!.doorKey!,
      },
    });
    await expect(
      verifyAdmissionHead({ ...at, door: fresh.room.door() }),
    ).rejects.toBeInstanceOf(DoorSquatted);
  });
});

describe("finding 12: bounded in-band door sessions", () => {
  test("a forwarder that sends more records than a session carries ends it", async () => {
    const link = new LinkCarrier("k".repeat(22), "door-reply", async () => {});
    for (let i = 0; i < 49; i++) link.push(i, Uint8Array.of(i));
    // The forty-ninth unread record overflowed the inbox: the session ended.
    const reader = link.receive(AbortSignal.timeout(1000));
    const got: number[] = [];
    await expect(
      (async () => {
        for await (const m of reader) got.push(m[0]);
      })(),
    ).rejects.toThrow("more than it may");
    expect(got.length).toBeLessThanOrEqual(48);
    const long = new LinkCarrier("k".repeat(22), "door-reply", async () => {});
    long.push(0, new Uint8Array(1024 * 1024 + 1));
    await expect(
      long.receive(AbortSignal.timeout(1000)).next(),
    ).rejects.toThrow("more than it may");
    expect(LINK_CARRIER_RECORDS).toBe(64);
  });
});

describe("finding 9: ICE hosts", () => {
  test("STUN and TURN hosts parse, IPv6 literals included", () => {
    expect(iceUrlHost("stun:stun.example.org:3478")).toBe("stun.example.org");
    expect(iceUrlHost("turns:TURN.Example.org?transport=tcp")).toBe(
      "turn.example.org",
    );
    expect(iceUrlHost("stun:[2001:db8::1]:3478")).toBe("2001:db8::1");
    expect(iceUrlHost("stun:192.0.2.1")).toBe("192.0.2.1");
    expect(
      operatorHosts({
        origin: "https://door.test",
        operator: { key: "k", name: "door" },
        roles: {
          signal: { url: "wss://signal.door.test/ws" },
          lookup: { urls: ["stun:[2001:db8::7]:3478"] },
        },
      }).sort(),
    ).toEqual(["2001:db8::7", "door.test", "signal.door.test"]);
  });
});

describe("native base64url, read strictly", () => {
  test("door fields accept only the canonical unpadded spelling", () => {
    const bytes = Uint8Array.of(1, 2, 255);
    const field = bytes.toBase64(BASE64URL);
    expect(field).toBe("AQL_");
    expect([...fromBase64Url(field)]).toEqual([1, 2, 255]);
    // The platform's loose reading accepts these; a door field does not.
    for (const odd of ["AQ==", "A QL_", "AR"])
      expect(() => fromBase64Url(odd)).toThrow("Invalid base64url");
    // These the platform refuses itself: bad padding, the other alphabet.
    for (const odd of ["AQL_=", "AQL/", "AQL+"])
      expect(() => fromBase64Url(odd)).toThrow();
  });
});
