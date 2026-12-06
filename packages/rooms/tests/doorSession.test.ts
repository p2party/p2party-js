import { wasmBinary } from "./support/environment";
import { describe, expect, mock, test } from "bun:test";
import * as sessionModule from "@p2party/session";
import * as envelopes from "../src/groupEnvelopes";
import {
  DoorKnockEnded,
  newDoorSigningKey,
  type DoorSignaling,
} from "../src/doorSignaling";
import {
  DOOR_SHORT_BYTES,
  DoorBudgetExceeded,
  DoorHandshakeFailed,
  DoorRefusals,
  holdDoorSession,
  openDoorSession,
} from "../src/doorSession";
import {
  admitThroughCarrier,
  channelCarrier,
  joinThroughCarrier,
  readHello,
  serveKnock,
  signHello,
} from "../src/doorAdmission";
import { DoorSquatted } from "../src/connectionProblems";
import { rollingInviteLink } from "../src/rollingGroupInvite";
import type { DynamicGroupInvite } from "../src/dynamicGroupTransport";
import type { RollingMember } from "../src/rollingGroupMembership";
import { knockPair } from "./support/doorFakes";
import { fakeSdp, Room } from "./support/doorRoom";
import { randomHex } from "./support/rollingGroup";

const pin = crypto.getRandomValues(new Uint8Array(32));
const key = () => crypto.getRandomValues(new Uint8Array(32));
const origin = "https://signal.example";
/**
 * The PIN handshakes door holders start, counted where a session is made,
 * apart from the refusal window under test: each is a session the holder
 * creates as the responder. Every call goes on to the session's own
 * createSession, so the module behaves as it does without the count.
 */
const holderHandshakes = { count: 0 };
const realSession = { ...sessionModule };
mock.module("@p2party/session", () => ({
  ...realSession,
  createSession: (...args: Parameters<typeof realSession.createSession>) => {
    if (args[0].role === "responder") holderHandshakes.count++;
    return realSession.createSession(...args);
  },
}));
const options = (guess = pin) => ({
  wasmBinary,
  origin,
  pin: guess,
  signalingKey: key(),
});

describe("the door's PIN session", () => {
  test("the right PIN opens a session that carries messages both ways", async () => {
    const { arrival, holder, accepted, knockId } = knockPair();
    const refusals = new DoorRefusals();
    const [a, h] = await Promise.all([
      openDoorSession(arrival, options()),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    expect(h).toBeDefined();
    expect(accepted).toEqual([knockId]);
    expect(Buffer.from(a.binding)).toEqual(Buffer.from(h!.binding));
    await a.send({ t: "request", kind: "join" });
    expect(await h!.receive()).toEqual({ t: "request", kind: "join" });
    await h!.send({ t: "carry", d: "AQ" });
    expect(await a.receive()).toEqual({ t: "carry", d: "AQ" });
    // A confirmed PIN gives its place in the window back.
    expect(refusals.busy).toBe(false);
    await Promise.all([a.destroy(), h!.destroy()]);
  });

  test("an admission with no valid answer is charged after all; a link's door keeps no window", () => {
    let now = 1_000_000;
    const typed = new DoorRefusals(2, 300_000, () => now);
    for (const refusals of [typed, typed]) {
      const at = refusals.reserve();
      expect(at).not.toBe(false);
      // The PIN was confirmed: its place is given back...
      refusals.settle(at as number, true);
      // ...and the admission behind it got no valid answer.
      refusals.charge();
    }
    expect(typed.busy).toBe(true);
    now += 300_001;
    expect(typed.busy).toBe(false);
    // The link's door: only the bound on knocks in flight.
    const link = new DoorRefusals(Infinity, 300_000, () => now, 2);
    for (let i = 0; i < 100; i++) {
      const at = link.reserve();
      expect(at).not.toBe(false);
      link.settle(at as number, false);
      link.charge();
    }
    expect(link.busy).toBe(false);
    const a = link.reserve(),
      b = link.reserve();
    expect(a).not.toBe(false);
    expect(b).not.toBe(false);
    expect(link.reserve()).toBe(false);
  });

  test("a session's binding names both of its keys, not only the knock", async () => {
    // Two sessions on the same knock and locator (one relayed by someone in
    // the middle, say) have the same channel id; a hello signed inside one
    // must not verify inside the other.
    const bindings: string[] = [];
    const first = knockPair();
    for (const pair of [
      first,
      knockPair(undefined, undefined, first.knockId),
    ]) {
      const [a, h] = await Promise.all([
        openDoorSession(pair.arrival, options()),
        holdDoorSession(pair.holder, {
          ...options(),
          refusals: new DoorRefusals(),
        }),
      ]);
      expect(Buffer.from(a.binding)).toEqual(Buffer.from(h!.binding));
      bindings.push(Buffer.from(a.binding).toString("hex"));
      await Promise.all([a.destroy(), h!.destroy()]);
    }
    expect(bindings[0]).not.toBe(bindings[1]);
  });

  test("a wrong PIN ends the knock as refused and counts against the door", async () => {
    const { arrival, holder, accepted } = knockPair();
    const refusals = new DoorRefusals(1);
    const [a, h] = await Promise.allSettled([
      openDoorSession(arrival, options(key())).then(async (c) => {
        await c.receive();
      }),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    expect(h).toEqual({ status: "fulfilled", value: undefined });
    // The arrival learns it from its own key confirmation, or from the
    // holder's refusal, whichever comes first.
    expect(a.status).toBe("rejected");
    const reason = (a as PromiseRejectedResult).reason as Error;
    expect(
      reason instanceof DoorHandshakeFailed ||
        (reason instanceof DoorKnockEnded && reason.reason === "refused"),
    ).toBe(true);
    expect(accepted).toEqual([]);
    expect(refusals.busy).toBe(true);
  });

  test("an arrival that abandons mid-handshake uses up a guess like a wrong PIN", async () => {
    let now = 1_000_000;
    const refusals = new DoorRefusals(3, 300_000, () => now);
    for (let i = 0; i < 3; i++) {
      const { arrival, holder } = knockPair();
      const held = holdDoorSession(holder, { ...options(), refusals });
      // The arrival sends its introduction, then gives up.
      arrival.send(new Uint8Array(66).fill(1));
      arrival.end("gone");
      expect(await held).toBeUndefined();
    }
    expect(refusals.busy).toBe(true);
    // The door turns the next knock, even a right one, away as busy.
    const { arrival, holder } = knockPair();
    const turned = holdDoorSession(holder, { ...options(), refusals });
    expect(await turned).toBeUndefined();
    await expect(openDoorSession(arrival, options())).rejects.toMatchObject({
      reason: "busy",
    });
    // Once the window ends, the right PIN gets in, and is not charged.
    now += 300_001;
    const next = knockPair();
    const [a, h] = await Promise.all([
      openDoorSession(next.arrival, options()),
      holdDoorSession(next.holder, { ...options(), refusals }),
    ]);
    expect(h).toBeDefined();
    expect(refusals.busy).toBe(false);
    await Promise.all([a.destroy(), h!.destroy()]);
  });

  /** One knock with a wrong PIN: "refused" after its handshake, or "busy"
   * when the door turned it away before one. */
  const wrongKnock = async (refusals: DoorRefusals) => {
    const { arrival, holder } = knockPair();
    const [a] = await Promise.allSettled([
      openDoorSession(arrival, options(key())).then(async (c) => {
        await c.receive();
      }),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    const reason = (a as PromiseRejectedResult).reason as Error;
    return reason instanceof DoorKnockEnded && reason.reason === "busy"
      ? "busy"
      : "refused";
  };

  test("50 wrong-PIN knocks, two in flight at a time, start the window's 30 handshakes; the rest are busy", async () => {
    let now = 5_000_000;
    const limit = 30;
    const refusals = new DoorRefusals(limit, 300_000, () => now);
    holderHandshakes.count = 0;
    // Two at a time, as many as may be in flight: each pair ends before the
    // next knocks, so only the window turns a knock away.
    const outcomes: string[] = [];
    for (let pair = 0; pair < 25; pair++)
      outcomes.push(
        ...(await Promise.all([wrongKnock(refusals), wrongKnock(refusals)])),
      );
    expect(holderHandshakes.count).toBe(limit);
    expect(outcomes.slice(0, limit)).toEqual(Array(limit).fill("refused"));
    expect(outcomes.slice(limit)).toEqual(Array(50 - limit).fill("busy"));
    // After the window, a right PIN still gets in.
    now += 300_001;
    const { arrival, holder } = knockPair();
    const [a, h] = await Promise.all([
      openDoorSession(arrival, options()),
      holdDoorSession(holder, { ...options(), refusals }),
    ]);
    expect(h).toBeDefined();
    await Promise.all([a.destroy(), h!.destroy()]);
  });

  test("50 concurrent wrong-PIN knocks start two handshakes, as many as may be in flight; the rest are busy", async () => {
    const refusals = new DoorRefusals(30, 300_000, () => 5_000_000);
    holderHandshakes.count = 0;
    const outcomes = await Promise.all(
      Array.from({ length: 50 }, () => wrongKnock(refusals)),
    );
    expect(holderHandshakes.count).toBe(2);
    expect(outcomes.filter((r) => r === "refused").length).toBe(2);
    expect(outcomes.filter((r) => r === "busy").length).toBe(48);
    expect(refusals.busy).toBe(false);
  });
});

describe("short records beside the cells", () => {
  const json = (value: unknown) =>
    new TextEncoder().encode(JSON.stringify(value));
  async function channels() {
    const { arrival, holder } = knockPair();
    const [a, h] = await Promise.all([
      openDoorSession(arrival, options()),
      holdDoorSession(holder, { ...options(), refusals: new DoorRefusals() }),
    ]);
    return { a, h: h!, arrival, holder };
  }

  test("a knock carries the offer, a 160 KiB proof in pieces, the candidates and the outcome", async () => {
    const { a, h, holder } = await channels();
    await a.send({ t: "request", kind: "join" });
    await h.receive();
    await h.send({ t: "hello", m: { invite: "x".repeat(20_000) } });
    expect((await a.receive()).t).toBe("hello");
    // The largest proof a coordinator makes: ten full pieces and a rest.
    const total = 160 * 1024;
    const pieces: Uint8Array[] = [];
    for (let at = 0; at < total; at += 16_000) {
      const piece = new Uint8Array(2 + Math.min(16_000, total - at)).fill(7);
      piece[0] = 1;
      piece[1] = pieces.length;
      pieces.push(piece);
    }
    expect(pieces.length).toBe(11);
    for (const piece of pieces) await h.short(piece);
    for (const piece of pieces) {
      const record = await a.receive();
      expect(record.t).toBe("short");
      expect(Buffer.from(record.bytes as Uint8Array)).toEqual(
        Buffer.from(piece),
      );
    }
    // Long records stop where the reserve for candidates begins.
    let more = 0;
    for (;;) {
      try {
        await h.short(pieces[0]);
        more++;
      } catch (error) {
        expect(error).toBeInstanceOf(DoorBudgetExceeded);
        break;
      }
    }
    expect(more).toBeLessThan(3);
    for (let i = 0; i < more; i++) await a.receive();
    // The candidates and the outcome still fit, whatever came before.
    const candidate = json({ ice: "candidate:" + "9".repeat(240) });
    for (let i = 0; i < 33; i++) await h.short(candidate);
    await h.short(json({ joined: true }));
    for (let i = 0; i < 33; i++)
      expect((await a.receive()).bytes).toEqual(candidate);
    expect(
      new TextDecoder().decode((await a.receive()).bytes as Uint8Array),
    ).toBe('{"joined":true}');
    // And nothing beyond what the server allows a knock each way.
    expect(holder.budget.frames).toBeGreaterThanOrEqual(0);
    expect(holder.budget.bytes).toBeGreaterThanOrEqual(0);
    await expect(h.send({ t: "carry", d: "AQ" })).rejects.toBeInstanceOf(
      DoorBudgetExceeded,
    );
    await Promise.all([a.destroy(), h.destroy()]);
  });

  test("a short record is at most one frame, in order, and never replayed", async () => {
    const { a, h, arrival, holder } = await channels();
    await expect(
      h.short(new Uint8Array(DOOR_SHORT_BYTES + 1)),
    ).rejects.toBeInstanceOf(DoorBudgetExceeded);
    await h.short(new Uint8Array(DOOR_SHORT_BYTES).fill(1));
    expect(((await a.receive()).bytes as Uint8Array).length).toBe(
      DOOR_SHORT_BYTES,
    );
    // A session message cannot pass for a short record.
    await h.send({ t: "short", bytes: [1] });
    await expect(a.receive()).rejects.toThrow("Invalid door message");
    void arrival;
    void holder;
    await Promise.all([a.destroy(), h.destroy()]);
  });
});

describe("the holder's hello names who the arrival answers", () => {
  async function offered() {
    const room = await Room.sized(2);
    const { arrival, holder } = knockPair(room.words.locator);
    const [a, h] = await Promise.all([
      openDoorSession(arrival, options()),
      holdDoorSession(holder, { ...options(), refusals: new DoorRefusals() }),
    ]);
    const invite = await room.group.createInvite(
      undefined,
      undefined,
      false,
      undefined,
      { door: 1 },
    );
    return { room, a, h: h!, invite, arrival, holder };
  }
  const swap = (invite: DynamicGroupInvite, to: RollingMember) => ({
    ...invite,
    coordinator: to,
    description: {
      type: "offer" as const,
      sdp: fakeSdp(to.fingerprint, "actpass"),
    },
  });

  test("an offer that names anyone but the coordinator the hello covers is a squat, before any description", async () => {
    const { room, a, h, invite } = await offered();
    const door = room.view.door!;
    const hello = await signHello(h, door, room.doorKey, invite);
    const commitment = room.words.locatorCommitment;
    const record = (offer: DynamicGroupInvite) => ({
      ...hello,
      m: { invite: rollingInviteLink(offer), prekey: "AA" },
    });
    const read = await readHello(a, record(invite), commitment);
    expect(read.invite.coordinator).toEqual(invite.coordinator);
    expect(read.invite.head).toBe(invite.head);
    // The holder's hello covers one coordinator, with its connection
    // certificate, at one anchor and head.
    const other = room.view.members.find(
      (m) => m.identity !== invite.coordinator.identity,
    )!;
    for (const offer of [
      swap(invite, other),
      swap(invite, { ...invite.coordinator, fingerprint: randomHex(32) }),
      { ...invite, head: randomHex(64) },
      { ...invite, anchor: randomHex(64) },
    ])
      await expect(
        readHello(a, record(offer), commitment),
      ).rejects.toBeInstanceOf(DoorSquatted);
    // A hello for another locator, or made in another session.
    await expect(
      readHello(a, record(invite), randomHex(64)),
    ).rejects.toBeInstanceOf(DoorSquatted);
    const elsewhere = await offered();
    await expect(
      readHello(elsewhere.a, record(invite), commitment),
    ).rejects.toBeInstanceOf(DoorSquatted);
    // A key that knows the words but is not the door's.
    const stranger = await newDoorSigningKey();
    await expect(
      readHello(
        a,
        {
          ...(await signHello(h, door, stranger, invite)),
          m: { invite: rollingInviteLink(invite) },
        },
        commitment,
      ),
    ).rejects.toBeInstanceOf(DoorSquatted);
    await Promise.all([a.destroy(), h.destroy()]);
  });

  test("a holder passes on no offer but its own coordinator's", async () => {
    const { room, a, invite, holder } = await offered();
    const other = room.view.members.find(
      (m) => m.identity !== invite.coordinator.identity,
    )!;
    const steps: string[] = [];
    // Serve the same knock again as the holder would: its session is the
    // one `offered` opened, so use a fresh pair.
    void holder;
    await a.destroy();
    const pair = knockPair(room.words.locator);
    const serving = serveKnock(
      pair.holder,
      { loginKey: key() } as unknown as DoorSignaling,
      {
        wasmBinary,
        origin,
        pin,
        anchor: room.view.anchor,
        door: room.view.door!,
        doorKey: room.doorKey,
        coordinator: () => room.host(),
        refusals: new DoorRefusals(),
        // A coordinator's reply that names another member.
        admit: (_request, carrier) =>
          carrier.send(
            new TextEncoder().encode(
              JSON.stringify({
                invite: rollingInviteLink(swap(invite, other)),
              }),
            ),
          ),
        onStep: (step) => steps.push(step),
      },
    );
    const channel = await openDoorSession(pair.arrival, options());
    await channel.send({ t: "request", kind: "join" });
    const record = await channel.receive();
    // No hello: the holder refused, and says so in a short record.
    expect(record.t).toBe("short");
    expect(
      JSON.parse(new TextDecoder().decode(record.bytes as Uint8Array)),
    ).toEqual({ refused: "The room did not admit this arrival." });
    pair.arrival.end("gone");
    await serving;
    expect(steps).toEqual(["failed"]);
    await channel.destroy();
  });
});

describe("a whole admission through a door session", () => {
  test("thirty candidates each way, sealed, stay inside the knock's budget", async () => {
    const room = await Room.create();
    const many = (net: string) =>
      Array.from(
        { length: 30 },
        (_, n) =>
          `candidate:${String(n)} 1 udp 2122260223 ${net}.${String(n)} 5${String(n).padStart(4, "0")} typ host generation 0 ufrag abcd network-id 1`,
      );
    room.ice.coordinator.push(...many("192.0.2"));
    room.ice.arrival.push(...many("198.51.100"));
    // The link opens once every candidate crossed the door, both ways.
    room.linkOpens = async () => {
      for (
        let i = 0;
        i < 400 &&
        (room.ice.appliedByCoordinator.length < 31 ||
          room.ice.appliedByArrival.length < 31);
        i++
      )
        await Bun.sleep(5);
    };
    const pair = knockPair(room.words.locator);
    const steps: string[] = [];
    const serving = serveKnock(
      pair.holder,
      { loginKey: key() } as unknown as DoorSignaling,
      {
        wasmBinary,
        origin,
        pin: room.words.pin,
        anchor: room.view.anchor,
        door: room.view.door!,
        doorKey: room.doorKey,
        coordinator: () => room.host(),
        refusals: new DoorRefusals(),
        admit: (request, carrier, knockId, signal) =>
          admitThroughCarrier(carrier, request, {
            group: room.group,
            module: envelopes,
            anchor: room.view.anchor,
            coordinator: room.view.host,
            signer: room.founder.signer,
            knockId,
            door: room.view.door!.epoch,
            proof: room.proof,
            wasmBinary,
            signal,
          }),
        onStep: (step) => steps.push(step),
      },
    );
    // The arrival, as enterThroughDoor runs one knock.
    const channel = await openDoorSession(pair.arrival, {
      ...options(),
      pin: room.words.pin,
    });
    await channel.send({ t: "request", kind: "join" });
    const hello = await readHello(
      channel,
      await channel.receive(),
      room.words.locatorCommitment,
    );
    const arrival = await room.arrival("Arrival");
    await joinThroughCarrier(channelCarrier(channel, hello.offer), {
      group: async () => arrival.group,
      module: envelopes,
      room: { anchor: hello.invite.anchor },
      knockId: pair.knockId,
      door: {
        locatorCommitment: room.words.locatorCommitment,
        doorKey: hello.door.doorKey!,
      },
      wasmBinary,
      signal: AbortSignal.timeout(20_000),
    });
    expect(room.view.members.length).toBe(2);
    // Every candidate crossed, in order, with the end of candidates.
    expect(room.ice.appliedByArrival).toEqual([...room.ice.coordinator, null]);
    expect(room.ice.appliedByCoordinator).toEqual([...room.ice.arrival, null]);
    // Inside what the server allows a knock each way: 64 frames, 256 KiB.
    for (const end of [pair.arrival, pair.holder]) {
      expect(end.budget.frames).toBeGreaterThanOrEqual(0);
      expect(end.budget.bytes).toBeGreaterThan(64 * 1024);
    }
    pair.arrival.end("done");
    await serving;
    expect(steps).toEqual(["admitted"]);
  });
});
