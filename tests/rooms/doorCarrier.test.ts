import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as envelopes from "../../src/rooms/groupEnvelopes";
import {
  admitThroughCarrier,
  forwardAdmission,
  joinThroughCarrier,
  LinkCarrier,
  type DoorRequest,
} from "../../src/rooms/doorAdmission";
import {
  answerLink,
  memoryCarriers,
  offerLink,
} from "../../src/rooms/linkExchange";
import {
  admissionCharged,
  DoorUnanswered,
} from "../../src/rooms/admissionLanes";
import { doorHolders } from "../../src/rooms/rollingGroupMembership";
import { Room } from "./support/doorRoom";

const knockId = () =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
const signal = () => AbortSignal.timeout(30_000);
const coordinate = (room: Room, knock: string) => ({
  group: room.group,
  module: envelopes,
  anchor: room.view.anchor,
  coordinator: room.founder.card.identity,
  signer: room.founder.signer,
  knockId: knock,
  door: room.view.door!.epoch,
  proof: room.proof,
  wasmBinary,
  signal: signal(),
});

describe("the door as an introduction carrier", () => {
  test("an arrival offered a link that gives no valid answer is charged; one the room never offered is not", async () => {
    const room = await Room.create();
    // The arrival reads the offer and answers nonsense.
    const [host, guest] = memoryCarriers();
    const knock = knockId();
    const unanswered = admitThroughCarrier(
      host,
      { t: "request", kind: "join" },
      { ...coordinate(room, knock), answerMs: 2000 },
    );
    const offers = guest.receive(signal())[Symbol.asyncIterator]();
    await offers.next();
    guest.close();
    const cause = await unanswered.catch((error: unknown) => error);
    expect(cause).toBeInstanceOf(DoorUnanswered);
    expect(admissionCharged(cause)).toBe(true);
    // A well-formed answer the room does not accept is no valid answer.
    const arrival = await room.arrival("Arrival");
    const [host2, guest2] = memoryCarriers();
    const knock2 = knockId();
    const refusing = new Proxy(room.group, {
      get: (target, name, receiver) =>
        name === "acceptAnswer"
          ? () => Promise.reject(Error("This reply does not match."))
          : Reflect.get(target, name, receiver),
    });
    const [admitted, joined] = await Promise.allSettled([
      admitThroughCarrier(
        host2,
        { t: "request", kind: "join" },
        { ...coordinate(room, knock2), group: refusing },
      ),
      joinThroughCarrier(guest2, {
        group: async () => arrival.group,
        door: room.door(),
        module: envelopes,
        room: { anchor: room.view.anchor },
        knockId: knock2,
        wasmBinary,
        signal: signal(),
      }),
    ]);
    expect(joined.status).toBe("rejected");
    expect(admitted.status).toBe("rejected");
    expect((admitted as PromiseRejectedResult).reason).toBeInstanceOf(
      DoorUnanswered,
    );
    // A door that cannot make an offer at all is the room's failure.
    const [closed] = memoryCarriers();
    const refused = await admitThroughCarrier(
      closed,
      { t: "request", kind: "join" },
      { ...coordinate(room, knockId()), door: undefined },
    ).catch((error: unknown) => error);
    expect(admissionCharged(refused)).toBe(false);
  });

  test("conformance: invitation, sealed answer and joined over a plain carrier", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    const [host, guest] = memoryCarriers();
    const knock = knockId();
    const [, joined] = await Promise.all([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        coordinate(room, knock),
      ),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        door: room.door(),
        module: envelopes,
        room: { anchor: room.view.anchor },
        knockId: knock,
        wasmBinary,
        signal: signal(),
      }),
    ]);
    expect(joined.invite.anchor).toBe(room.view.anchor);
    expect(doorHolders(room.view)).toContain(arrival.guest.card.identity);
  });

  test("the newcomer is told it joined before the room's own work after admitting it", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    const [host, guest] = memoryCarriers();
    // The room's work after the admission (a member link's coordinator
    // prepares its standby there, up to 15 s) is still running.
    let finish!: () => void;
    const working = new Promise<void>((resolve) => (finish = resolve));
    const offered = offerLink(host, {
      group: room.group,
      invite: () => room.group.createInvite(),
      signal: signal(),
      afterAccept: () => working,
    });
    const answered = answerLink(guest, {
      group: async () => arrival.group,
      room: { anchor: room.view.anchor },
      signal: signal(),
    });
    // Admitted, the newcomer waits at most 3 s for "joined"; told at once,
    // it is done well before.
    const told = await Promise.race([
      answered.then(() => true),
      Bun.sleep(2000).then(() => false),
    ]);
    finish();
    await Promise.all([offered, answered]);
    expect(told).toBe(true);
    expect(room.view.members.map((m) => m.identity)).toContain(
      arrival.guest.card.identity,
    );
  });

  test("R4.5: a holder that is not the coordinator forwards in-band and reads no answer", async () => {
    const room = await Room.create();
    room.ice.coordinator.push(
      "candidate:1 1 udp 1 192.0.2.7 50007 typ host",
      "candidate:2 1 udp 1 192.0.2.8 50008 typ host",
    );
    room.ice.arrival.push(
      "candidate:1 1 udp 1 198.51.100.7 51007 typ host",
      "candidate:2 1 udp 1 198.51.100.8 51008 typ host",
    );
    const arrival = await room.arrival("Arrival");
    const knock = knockId();
    // Arrival <-> holder: the PIN session, here a plain carrier.
    const [holderEnd, arrivalEnd] = memoryCarriers();
    // Holder <-> coordinator: door-admit and door-reply records on their link.
    const relayed: { kind: string; bytes?: Uint8Array }[] = [];
    let coordinatorLink: LinkCarrier | undefined;
    let admitted: Promise<void> | undefined;
    const atCoordinator = async (frame: {
      kind: string;
      knock: string;
      seq?: number;
      bytes?: Uint8Array;
    }) => {
      relayed.push(frame);
      if (frame.kind === "door-cancel") return coordinatorLink?.cancel();
      if (!coordinatorLink) {
        // The first record is the request.
        const request = JSON.parse(
          new TextDecoder().decode(frame.bytes),
        ) as DoorRequest;
        coordinatorLink = new LinkCarrier(
          frame.knock,
          "door-reply",
          async (reply) => {
            relayed.push(reply);
            queueMicrotask(() =>
              reply.kind === "door-cancel"
                ? holderLink.cancel()
                : holderLink.push(reply.seq!, reply.bytes!),
            );
          },
          0,
          1,
        );
        admitted = admitThroughCarrier(
          coordinatorLink,
          request,
          coordinate(room, frame.knock),
        );
        return;
      }
      const link = coordinatorLink;
      queueMicrotask(() => link.push(frame.seq!, frame.bytes!));
    };
    const holderLink: LinkCarrier = new LinkCarrier(
      knock,
      "door-admit",
      atCoordinator,
    );
    const [, joined] = await Promise.all([
      forwardAdmission(
        holderEnd,
        holderLink,
        { t: "request", kind: "join" },
        signal(),
      ),
      joinThroughCarrier(arrivalEnd, {
        group: async () => arrival.group,
        door: room.door(),
        module: envelopes,
        room: { anchor: room.view.anchor },
        knockId: knock,
        wasmBinary,
        signal: signal(),
      }),
    ]);
    await admitted;
    expect(joined.invite.coordinator.identity).toBe(room.founder.card.identity);
    expect(room.view.members.map((m) => m.identity)).toContain(
      arrival.guest.card.identity,
    );
    // The holder relayed door-admit and door-reply records.
    expect(relayed.map((r) => r.kind)).toContain("door-admit");
    expect(relayed.map((r) => r.kind)).toContain("door-reply");
    // None of what it relayed shows the arrival's answer: its certificate
    // pin and its description were sealed to the coordinator's prekey.
    const pin = arrival.guest.card.fingerprint
      .toUpperCase()
      .match(/../g)!
      .join(":");
    const text = (bytes?: Uint8Array) =>
      bytes ? Buffer.from(bytes).toString("latin1") : "";
    for (const record of relayed) {
      expect(text(record.bytes)).not.toContain(pin);
      expect(text(record.bytes)).not.toContain("a=setup:active");
      // Nor a candidate or the outcome, of either end.
      expect(text(record.bytes)).not.toContain("192.0.2.");
      expect(text(record.bytes)).not.toContain("198.51.100.");
      expect(text(record.bytes)).not.toContain("joined");
    }
    // Both ends applied the other's candidates, in order.
    expect(room.ice.appliedByArrival).toEqual([...room.ice.coordinator, null]);
    for (let i = 0; i < 200 && room.ice.appliedByCoordinator.length < 3; i++)
      await Bun.sleep(5);
    expect(room.ice.appliedByCoordinator).toEqual([...room.ice.arrival, null]);
  });

  test("a coordinator that cannot admit answers refused, and the arrival stops", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Refused");
    const [host, guest] = memoryCarriers();
    const knock = knockId();
    room.group.acceptAnswer = () => Promise.reject(Error("no quorum"));
    const results = await Promise.allSettled([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        coordinate(room, knock),
      ),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        door: room.door(),
        module: envelopes,
        room: { anchor: room.view.anchor },
        knockId: knock,
        wasmBinary,
        signal: signal(),
      }),
    ]);
    expect(results.map((r) => r.status)).toEqual(["rejected", "rejected"]);
  });
});
