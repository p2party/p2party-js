import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import * as sdk from "../../src/session";
import {
  admitThroughCarrier,
  forwardAdmission,
  joinThroughCarrier,
  LinkCarrier,
  memoryCarriers,
  type DoorRequest,
} from "../../src/room/doorAdmission";
import { doorHolders } from "../../src/room/rollingGroupMembership";
import { Room } from "./support/doorRoom";
import type { DoorHeadStatement } from "../../src/room/doorFreshness";

const knockId = () =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
const signal = () => AbortSignal.timeout(30_000);
const coordinate = (
  room: Room,
  knock: string,
  statement: DoorHeadStatement,
) => ({
  group: room.group,
  module: sdk,
  anchor: room.view.anchor,
  coordinator: room.founder.card.identity,
  signer: room.founder.signer,
  knockId: knock,
  door: room.view.door!.epoch,
  statement: async () => statement,
  wasmBinary,
  signal: signal(),
});

describe("the door as an introduction carrier", () => {
  test("conformance: invitation, sealed answer and joined over a plain carrier", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    const [host, guest] = memoryCarriers();
    const knock = knockId();
    const session = await room.sessionProof();
    const [, joined] = await Promise.all([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        coordinate(room, knock, session.statement),
      ),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        door: session.proof,
        module: sdk,
        anchor: room.view.anchor,
        knockId: knock,
        wasmBinary,
        signal: signal(),
      }),
    ]);
    expect(joined.invite.anchor).toBe(room.view.anchor);
    expect(doorHolders(room.view)).toContain(arrival.guest.card.identity);
  });

  test("R4.5: a holder that is not the coordinator forwards in-band and reads no answer", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    const knock = knockId();
    const session = await room.sessionProof();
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
            queueMicrotask(() => holderLink.push(reply.seq!, reply.bytes!));
          },
          0,
          1,
        );
        admitted = admitThroughCarrier(
          coordinatorLink,
          request,
          coordinate(room, frame.knock, session.statement),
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
        door: session.proof,
        module: sdk,
        anchor: room.view.anchor,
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
    }
  });

  test("a coordinator that cannot admit answers refused, and the arrival stops", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Refused");
    const [host, guest] = memoryCarriers();
    const knock = knockId();
    const session = await room.sessionProof();
    room.group.acceptAnswer = () => Promise.reject(Error("no quorum"));
    const results = await Promise.allSettled([
      admitThroughCarrier(
        host,
        { t: "request", kind: "join" },
        coordinate(room, knock, session.statement),
      ),
      joinThroughCarrier(guest, {
        group: async () => arrival.group,
        door: session.proof,
        module: sdk,
        anchor: room.view.anchor,
        knockId: knock,
        wasmBinary,
        signal: signal(),
      }),
    ]);
    expect(results.map((r) => r.status)).toEqual(["rejected", "rejected"]);
  });
});
