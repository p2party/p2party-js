/**
 * The SDK's fixes for the independent review of the words-and-PIN door
 * (research/reports/2026-12-05-door-security-review). Each describe names
 * the finding it covers.
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as sdk from "../../src/session";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  doorHolders,
  nextDoor,
  proveRollingJoin,
  rollingDeparture,
  rollingDoor,
  signDoorConsent,
  type RollingProposal,
} from "../../src/room/rollingGroupMembership";
import {
  admitThroughCarrier,
  DoorCoordinatorUnproven,
  DoorSquatted,
  enterThroughDoor,
  joinThroughCarrier,
  LinkCarrier,
  LINK_CARRIER_RECORDS,
  memoryCarriers,
  packChainProof,
  verifyInvitationProof,
  type DoorInstance,
} from "../../src/room/doorAdmission";
import {
  DoorFreshnessBook,
  doorQuorum,
  signDoorFreshness,
  verifyDoorAttestation,
} from "../../src/room/doorFreshness";
import {
  BASE64URL,
  DoorKnockEnded,
  fromBase64Url,
} from "../../src/room/doorSignaling";
import { doorRank, iceUrlHost, operatorHosts } from "../../src/room/doorKeeper";
import { FakeDoorServers } from "./support/doorFakes";
import { Room } from "./support/doorRoom";
import { member, randomHex } from "./support/rollingGroup";

const instance = (origin: string): DoorInstance => ({
  origin,
  operator: { key: "ed25519." + origin },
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
    const [host, guest] = memoryCarriers();
    const knock = crypto
      .getRandomValues(new Uint8Array(16))
      .toBase64(BASE64URL);
    await Promise.all([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        {
          group: room.group,
          module: sdk,
          anchor: room.view.anchor,
          coordinator: room.founder.card.identity,
          signer: room.founder.signer,
          knockId: knock,
          door: room.view.door!.epoch,
          freshness: () => room.attest(),
          history: () => ({
            genesis: room.chain.genesis,
            certificates: [...room.chain.certificates],
          }),
          wasmBinary,
          signal: AbortSignal.timeout(30_000),
        },
      ),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        module: sdk,
        anchor: room.view.anchor,
        knockId: knock,
        wasmBinary,
        signal: AbortSignal.timeout(30_000),
      }),
    ]);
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
      module: sdk,
      wasmBinary,
      name: room.words.name,
      pin: room.words.words,
      instances: origins.map(instance),
      group: async () => arrival.group,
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
        module: sdk,
        wasmBinary,
        name: room.words.name,
        pin: room.words.words,
        instances: origins.map(instance),
        group: async () => arrival.group,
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
        module: sdk,
        wasmBinary,
        name: room.words.name,
        pin: room.words.words,
        instances: origins.map(instance),
        group: async () => arrival.group,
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

describe("finding 3: a member that leaves for good makes the door stale", () => {
  async function departed() {
    const room = await Room.create();
    const certify = async (
      p: RollingProposal,
      evidence?: (id: string) => Record<string, unknown> | undefined,
    ) => {
      const voters = [...room.devices.values()].filter((d) =>
        room.view.members.some((m) => m.identity === d.card.identity),
      );
      const votes = await Promise.all(
        voters.map((d) =>
          d.voter.vote(room.view, p, evidence?.(d.card.identity) as never),
        ),
      );
      const cert = await certifyRollingChange(room.view, p, votes);
      room.chain.certificates.push(cert);
      room.view = await applyRollingCertificate(room.view, cert);
    };
    // Two members admitted by link (no door), one of whom leaves.
    const extras = [await member("Extra 1"), await member("Extra 2")];
    for (const extra of extras) {
      room.devices.set(extra.card.identity, extra);
      const grant = await authorizeRollingJoin(
        room.view,
        extra.card,
        room.founder.signer,
      );
      await certify(await proveRollingJoin(room.view, grant, extra.signer));
    }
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
      rollingDeparture(room.view, extra.card.identity, true),
      () => ({
        disconnectedMember: extra.card.identity,
      }),
    );
    expect(room.view.doorStale).toBeUndefined();
    const fresh = await departed();
    await fresh.certify(
      rollingDeparture(fresh.room.view, fresh.extra.card.identity),
      fresh.evidence,
    );
    expect(fresh.room.view.doorStale).toBe(true);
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
  });
});

describe("finding 6: the arrival checks who admits it before it seals anything", () => {
  test("a holder that names another coordinator is caught before any description", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    // A malicious holder substitutes itself: the invitation names a member
    // that is not the room's coordinator at its head.
    const holder = await member("Holder");
    const real = room.group.createInvite;
    room.group.createInvite = async (...args) => ({
      ...(await real(...args)),
      coordinator: holder.card,
      description: {
        type: "offer",
        sdp: (await real(...args)).description.sdp.replace(
          /a=fingerprint:sha-256 [0-9A-F:]+/u,
          `a=fingerprint:sha-256 ${holder.card.fingerprint.toUpperCase().match(/../g)!.join(":")}`,
        ),
      },
    });
    const [host, guest] = memoryCarriers();
    const knock = crypto
      .getRandomValues(new Uint8Array(16))
      .toBase64(BASE64URL);
    let created = false;
    const results = await Promise.allSettled([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        {
          group: room.group,
          module: sdk,
          anchor: room.view.anchor,
          coordinator: room.founder.card.identity,
          signer: room.founder.signer,
          knockId: knock,
          door: room.view.door!.epoch,
          freshness: () => room.attest(),
          history: () => ({
            genesis: room.chain.genesis,
            certificates: [...room.chain.certificates],
          }),
          wasmBinary,
          signal: AbortSignal.timeout(5000),
          answerMs: 2000,
        },
      ),
      joinThroughCarrier(guest, {
        group: async () => {
          created = true;
          return arrival.group;
        },
        module: sdk,
        anchor: room.view.anchor,
        knockId: knock,
        door: {
          locatorCommitment: room.words.locatorCommitment,
          doorKey: room.view.door!.doorKey!,
          epoch: room.view.door!.epoch,
        },
        wasmBinary,
        signal: AbortSignal.timeout(5000),
      }),
    ]);
    expect(results[1].status).toBe("rejected");
    expect((results[1] as PromiseRejectedResult).reason).toBeInstanceOf(
      DoorCoordinatorUnproven,
    );
    // The arrival made no group, so no description and no candidate.
    expect(created).toBe(false);
  });

  test("a proof of another door's room is refused", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    const [host, guest] = memoryCarriers();
    const knock = crypto
      .getRandomValues(new Uint8Array(16))
      .toBase64(BASE64URL);
    const results = await Promise.allSettled([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        {
          group: room.group,
          module: sdk,
          anchor: room.view.anchor,
          coordinator: room.founder.card.identity,
          signer: room.founder.signer,
          knockId: knock,
          door: room.view.door!.epoch,
          freshness: () => room.attest(),
          history: () => ({
            genesis: room.chain.genesis,
            certificates: [...room.chain.certificates],
          }),
          wasmBinary,
          signal: AbortSignal.timeout(5000),
          answerMs: 2000,
        },
      ),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        module: sdk,
        anchor: room.view.anchor,
        knockId: knock,
        door: {
          locatorCommitment: "0".repeat(128),
          doorKey: room.view.door!.doorKey!,
          epoch: room.view.door!.epoch,
        },
        wasmBinary,
        signal: AbortSignal.timeout(5000),
      }),
    ]);
    expect((results[1] as PromiseRejectedResult).reason).toBeInstanceOf(
      DoorCoordinatorUnproven,
    );
  });
});

describe("finding 12: bounded in-band door sessions", () => {
  test("a forwarder that sends more records than a session carries ends it", async () => {
    const link = new LinkCarrier("k".repeat(22), "door-reply", async () => {});
    for (let i = 0; i < 9; i++) link.push(i, Uint8Array.of(i));
    // The ninth unread record overflowed the inbox: the session ended.
    const reader = link.receive(AbortSignal.timeout(1000));
    const got: number[] = [];
    await expect(
      (async () => {
        for await (const m of reader) got.push(m[0]);
      })(),
    ).rejects.toThrow("more than it may");
    expect(got.length).toBeLessThanOrEqual(8);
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
        operator: { key: "k" },
        roles: {
          signal: { url: "wss://signal.door.test/ws" },
          lookup: { urls: ["stun:[2001:db8::7]:3478"] },
        },
      }).sort(),
    ).toEqual(["2001:db8::7", "door.test", "signal.door.test"]);
  });
});

describe("freshness: an old prefix of the chain needs today's quorum", () => {
  /** A room of `size` members with the door on. */
  async function sized(size: number) {
    const room = await Room.create();
    for (let i = 1; i < size; i++) {
      const extra = await member("Member " + String(i));
      room.devices.set(extra.card.identity, extra);
      const grant = await authorizeRollingJoin(
        room.view,
        extra.card,
        room.founder.signer,
      );
      const p = await proveRollingJoin(room.view, grant, extra.signer);
      const voters = [...room.devices.values()].filter((d) =>
        room.view.members.some((m) => m.identity === d.card.identity),
      );
      const votes = await Promise.all(
        voters.map((d) => d.voter.vote(room.view, p)),
      );
      const cert = await certifyRollingChange(room.view, p, votes);
      room.chain.certificates.push(cert);
      room.view = await applyRollingCertificate(room.view, cert);
    }
    return room;
  }
  const check = async (room: Room, attestation: unknown) =>
    verifyInvitationProof(
      await room.group.createInvite(undefined, undefined, false, undefined, {
        door: room.view.door!.epoch,
      }),
      await packChainProof({
        genesis: room.chain.genesis,
        certificates: [...room.chain.certificates],
      }),
      room.view.anchor,
      {
        locatorCommitment: room.words.locatorCommitment,
        doorKey: room.view.door!.doorKey!,
        epoch: room.view.door!.epoch,
        attestation,
      },
    );
  const signedBy = async (room: Room, count: number, at = Date.now()) => {
    const full = await room.attest(at);
    return { ...full, signatures: full.signatures.slice(0, count) };
  };

  test("an honest holder's hello passes; none, or a stale one, is refused", async () => {
    const room = await sized(3);
    expect(doorQuorum(room.view)).toBe(2);
    await check(room, await room.attest());
    await expect(check(room, undefined)).rejects.toBeInstanceOf(
      DoorCoordinatorUnproven,
    );
    // Replayed: signed nine minutes ago, past three minutes and the skew.
    await expect(
      check(room, await room.attest(Date.now() - 9 * 60_000)),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  });

  test("a removed member's old prefix has no fresh quorum", async () => {
    const room = await sized(3);
    const removed = [...room.devices.values()].find(
      (d) => d.card.identity !== room.founder.card.identity,
    )!;
    // The old prefix, where the removed member still belonged: it signs it
    // itself today, but the others moved on and sign only their new head.
    const old = {
      genesis: room.chain.genesis,
      certificates: [...room.chain.certificates],
    };
    const oldView = room.view;
    const own = await signDoorFreshness(oldView, removed.signer);
    const attestation = {
      head: oldView.head,
      epoch: oldView.epoch,
      door: oldView.door!.epoch,
      signatures: [own],
    };
    await expect(
      verifyInvitationProof(
        await room.group.createInvite(undefined, undefined, false, undefined, {
          door: oldView.door!.epoch,
        }),
        await packChainProof(old),
        oldView.anchor,
        {
          locatorCommitment: room.words.locatorCommitment,
          doorKey: oldView.door!.doorKey!,
          epoch: oldView.door!.epoch,
          attestation,
        },
      ),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  });

  test("one member offline closes no door, in a room of two or of five", async () => {
    const two = await sized(2);
    expect(doorQuorum(two.view)).toBe(1);
    await check(two, await signedBy(two, 1));
    const five = await sized(5);
    expect(doorQuorum(five.view)).toBe(3);
    await check(five, await signedBy(five, 4));
    await check(five, await signedBy(five, 3));
    await expect(check(five, await signedBy(five, 2))).rejects.toBeInstanceOf(
      DoorCoordinatorUnproven,
    );
  });

  test("the coordinator's book keeps the newest signature of each member of its head", async () => {
    const room = await sized(3);
    const book = new DoorFreshnessBook();
    const devices = [...room.devices.values()];
    expect(book.attestation(room.view)).toBeUndefined();
    await book.add(
      room.view,
      await signDoorFreshness(room.view, devices[0].signer),
    );
    expect(book.attestation(room.view)).toBeUndefined();
    // A forged signature, or one by a non-member, counts for nothing.
    const outsider = await member("Outsider");
    expect(
      await book.add(
        room.view,
        await signDoorFreshness(room.view, outsider.signer),
      ),
    ).toBe(false);
    const ready = book.ready(room.view, AbortSignal.timeout(2000));
    await book.add(
      room.view,
      await signDoorFreshness(room.view, devices[1].signer),
    );
    const attestation = await ready;
    expect(attestation.signatures.length).toBe(2);
    await verifyDoorAttestation(room.view, attestation);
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
