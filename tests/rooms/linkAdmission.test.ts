/**
 * One admission, several carriers. A door (typed words and PIN, or one
 * derived from a link) only carries the signalling of a newcomer's first
 * link; the room's one admission runs over that link: the certified chain
 * from the anchor, the coordinator, the door record at the head and its
 * freshness. These tests run that admission with the functions the
 * transport runs (tests/rooms/support/doorRoom.ts, `admitOverLink`).
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import {
  generateContactSigningKey,
  generateSessionIdentity,
} from "../../src/entries/session";
import type { DynamicFrame } from "../../src/rooms/dynamicGroupWire";
import { nativeContactProvider } from "../../src/rooms/signing";
import {
  authorizeRollingJoin,
  createRollingSigner,
  createRollingVoter,
  doorHolders,
  nextDoor,
  rollingDeparture,
  rollingDoor,
  rollingHandoff,
  rollingInvitation,
  applyRollingCertificate,
  certifyRollingChange,
  signRollingStandby,
  signDoorConsent,
  verifyRollingChain,
  type RollingCertificate,
  type RollingChain,
  type RollingView,
} from "../../src/rooms/rollingGroupMembership";
import type { ForkRequest } from "./support/forkWorker";
import {
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorSquatted,
  LinkTooOld,
} from "../../src/rooms/connectionProblems";
import { PROOF_PIECE_BYTES } from "../../src/rooms/linkExchange";
import {
  doorQuorum,
  DoorFreshnessBook,
  signDoorFreshness,
  verifyDoorFreshness,
} from "../../src/rooms/doorFreshness";
import {
  packSuccessorProof,
  SUCCESSOR_PROOF_BYTES,
  verifyAdmissionHead,
  verifySuccessorProof,
} from "../../src/rooms/linkAdmission";
import {
  HistorySuffix,
  historyPage,
} from "../../src/rooms/dynamicGroupHistory";
import { BASE64URL } from "../../src/rooms/doorSignaling";
import { admitOverLink, Room } from "./support/doorRoom";
import { member, randomHex, type Device } from "./support/rollingGroup";

const dir = new URL("../../src/rooms/", import.meta.url);
const sources = Object.fromEntries(
  readdirSync(dir)
    .filter((f) => f.endsWith(".ts"))
    .map((f) => [f, readFileSync(new URL(f, dir), "utf8")]),
);
const count = (text: string, part: string) => text.split(part).length - 1;

/** A member whose identity signs with a post-quantum suite. */
async function postQuantumMember(
  name: string,
  suite: "ML-DSA-65" | "SLH-DSA-SHA2-192s" = "ML-DSA-65",
): Promise<Device> {
  const contact = await generateContactSigningKey(
    suite,
    await nativeContactProvider(),
  );
  const signer = await createRollingSigner({ contact });
  return {
    signer,
    voter: createRollingVoter(signer),
    card: { identity: signer.identity, fingerprint: randomHex(32), name },
  };
}
/** A member whose keys the test keeps, to use them in another process. */
async function keyed(name: string) {
  const keys = await generateSessionIdentity({ wasmBinary });
  const copy = structuredClone({
    ed25519PublicKey: keys.ed25519PublicKey,
    ed25519SecretKey: keys.ed25519SecretKey,
  });
  const signer = await createRollingSigner(keys);
  const device: Device = {
    signer,
    voter: createRollingVoter(signer),
    card: { identity: signer.identity, fingerprint: randomHex(32), name },
  };
  return { device, keys: copy };
}
/** One more member on `chain`, added and seated: both changes voted in
 * another process that holds the members' keys
 * (tests/rooms/support/forkWorker.ts). */
function elsewhere(request: ForkRequest): Promise<RollingCertificate[]> {
  const worker = new Worker(
    new URL("./support/forkWorker.ts", import.meta.url).href,
  );
  return new Promise<RollingCertificate[]>((resolve, reject) => {
    worker.onmessage = ({ data }: MessageEvent) =>
      "error" in data ? reject(Error(String(data.error))) : resolve(data);
    worker.onerror = (event) => reject(Error(event.message));
    worker.postMessage(request);
  }).finally(() => worker.terminate());
}
/** A returning member's request and what it holds: its stored view. */
const returning = (stored: RollingView, seat: Device) => ({
  request: {
    t: "request" as const,
    kind: "return" as const,
    seat: seat.card.identity,
    knows: { coordinator: stored.host, head: stored.head },
  },
  room: {
    anchor: stored.anchor,
    groupId: stored.roomId,
    head: stored.head,
    coordinator: stored.host,
    view: stored,
  },
});
/** Turn the door on again with new words and a new key. */
async function rotate(room: Room) {
  const fields = {
    state: "on" as const,
    locatorCommitment: randomHex(64),
    doorKey: crypto.getRandomValues(new Uint8Array(32)).toBase64(BASE64URL),
    by: room.view.host,
  };
  await room.certify(
    await rollingDoor(
      room.view,
      fields,
      await signDoorConsent(
        room.view,
        nextDoor(room.view, fields),
        room.devices.get(room.view.host)!.signer,
      ),
    ),
  );
  return {
    locatorCommitment: fields.locatorCommitment,
    doorKey: fields.doorKey,
  };
}
/**
 * The coordinator changes. With `retain` the others elect `successor` after
 * they lost the coordinator, whose seat is paused; without, the coordinator
 * leaves for good and names it.
 */
async function handOff(room: Room, successor: string, retain = true) {
  const leaving = room.view.host;
  await room.certify(
    await rollingHandoff(room.view, successor, retain),
    (id) =>
      id === leaving ? { selfDeparture: true } : { hostDisconnected: true },
    retain ? [leaving] : [],
  );
  expect(room.view.host).toBe(successor);
}

describe("one admission: the door carries a link, the link admits", () => {
  test("the transport checks every admission at one place, before it signs", () => {
    const transport = sources["dynamicGroupTransport.ts"];
    // One call, in endPage, ahead of the newcomer's proof.
    expect(count(transport, "verifyAdmissionHead(")).toBe(1);
    const check = transport.indexOf("await verifyAdmissionHead(");
    const proof = transport.indexOf("await proveRollingJoin(");
    const sent = transport.indexOf('kind: "proof"');
    expect(check).toBeGreaterThan(transport.indexOf("async function endPage("));
    expect(proof).toBeGreaterThan(check);
    expect(sent).toBeGreaterThan(proof);
    // Nothing else in the room calls it or keeps a check of its own.
    for (const [file, text] of Object.entries(sources))
      if (file !== "dynamicGroupTransport.ts" && file !== "linkAdmission.ts")
        expect(text).not.toContain("verifyAdmissionHead(");
    // One welcome, one answer to it.
    expect(count(transport, 'kind: "welcome"')).toBe(1);
    expect(count(transport, 'f.kind === "welcome"')).toBe(1);
  });

  test("every door runs one exchange, and every link trickles through one implementation", () => {
    // The offer, answer, candidates and outcome: linkExchange.ts, for a
    // door session and for an introduction through stores alike.
    const calling = (call: string) =>
      Object.entries(sources)
        .filter(([, text]) => text.includes(call))
        .map(([file]) => file)
        .sort();
    expect(calling("group.answerInvite(")).toEqual(["linkExchange.ts"]);
    expect(calling("group.acceptAnswer(")).toEqual(["linkExchange.ts"]);
    expect(calling(".trickle(invite.id")).toEqual(["linkExchange.ts"]);
    expect(sources["groupIntroduction.ts"]).toContain("await offerLink(");
    expect(sources["groupIntroduction.ts"]).toContain("await answerLink(");
    expect(sources["doorAdmission.ts"]).toContain("await offerLink(");
    expect(sources["doorAdmission.ts"]).toContain("await answerLink(");
    // One place waits for the browser to finish gathering, behind a flag;
    // only codes a person carries, and a link looking at its own
    // candidates, set it.
    expect(calling("iceGatheringState")).toEqual(["volunteerChannels.ts"]);
    expect(calling("GATHER_MS")).toEqual([
      "dynamicGroupTransport.ts",
      "volunteerChannels.ts",
      "volunteerTransport.ts",
    ]);
    const transport = sources["dynamicGroupTransport.ts"];
    expect(transport).toContain("handCarried ? GATHER_MS : undefined");
    expect(transport).toContain(
      "via?.handCarried === false ? undefined : GATHER_MS",
    );
    // Member links never wait: their descriptions take no gathering time.
    expect(transport).toContain('await edge.description("offer");');
    expect(transport).toContain('await edge.description("answer");');
    // One control lane, for a hop and for a door session.
    expect(calling("new ControlLane(")).toEqual(["controlLane.ts"]);
    // One lane implementation: a hop's control records, a door session's
    // short records, and the sealed channel between arrival and coordinator.
    expect(calling("ControlLane.create(")).toEqual([
      "doorAdmission.ts",
      "doorSession.ts",
      "dynamicGroupLink.ts",
    ]);
    expect(calling("AES-GCM")).not.toContain("doorAdmission.ts");
  });

  test("a door verifies no chain and no member set of its own", () => {
    for (const file of [
      "doorAdmission.ts",
      "doorSession.ts",
      "doorSignaling.ts",
      "doorKeeper.ts",
    ]) {
      const text = sources[file];
      for (const gone of [
        "verifyRollingChain",
        "applyRollingCertificate",
        "verifyDoorFreshness",
        "verifyDoorAdmission",
        "readClaimedHead",
        "verifyInvitationStatement",
        "statementDigest",
        "DoorHeadStatement",
      ])
        expect(text).not.toContain(gone);
    }
    // The statement that listed its own members is gone from the room.
    for (const text of Object.values(sources)) {
      expect(text).not.toContain("readClaimedHead");
      expect(text).not.toContain("door-head");
    }
    // Freshness is counted against the verified head only.
    const freshness = sources["doorFreshness.ts"];
    expect(freshness).toContain(
      "view.members.some((m) => m.identity === f.member)",
    );
    expect(freshness).not.toMatch(/\.members\.includes\(/u);
  });

  test("a typed-PIN arrival and a link arrival are admitted by the same steps", async () => {
    const room = await Room.sized(2);
    const typed = await room.arrival("Typed");
    await room.admit(typed);
    // A link named the room, its head and its coordinator.
    const linked = await room.arrival("Linked");
    await room.admit(linked, {
      request: {
        t: "request",
        kind: "join",
        knows: { coordinator: room.view.host, head: room.view.head },
      },
      room: {
        anchor: room.view.anchor,
        groupId: room.view.roomId,
        head: room.view.head,
        coordinator: room.view.host,
      },
    });
    for (const arrival of [typed, linked]) {
      expect(arrival.seen.answered).toBe(1);
      expect(arrival.seen.refusal).toBeUndefined();
      expect(doorHolders(room.view)).toContain(arrival.guest.card.identity);
    }
    expect(room.view.members.length).toBe(4);
  });
});

describe("what the link refuses", () => {
  test("a fabricated member set: only members of the verified head count", async () => {
    const room = await Room.sized(3);
    const view = room.view;
    const invented = await Promise.all(
      ["A", "B", "C"].map((name) => member(name)),
    );
    // Signatures of members nobody certified, however many.
    const forged = await Promise.all(
      invented.map((d) => signDoorFreshness(view, d.signer)),
    );
    await expect(verifyDoorFreshness(view, forged)).rejects.toBeInstanceOf(
      DoorNotCurrent,
    );
    // An attestation that brings its own member list is not read at all.
    await expect(
      verifyDoorFreshness(view, {
        members: invented.map((d) => d.card.identity),
        signatures: forged,
      }),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    // One real signature beside them is still one of three: no quorum.
    const one = await signDoorFreshness(view, room.founder.signer);
    await expect(
      verifyDoorFreshness(view, [...forged.slice(0, 2), one]),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    // The same member counted twice is one member.
    await expect(
      verifyDoorFreshness(view, [
        one,
        await signDoorFreshness(view, room.founder.signer, Date.now() - 1),
      ]),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    // Through the door: the arrival answers, then refuses over its link.
    room.fresh = async () => forged;
    const arrival = await room.arrival("Arrival");
    await expect(room.admit(arrival)).rejects.toBeInstanceOf(DoorNotCurrent);
    expect(room.view.members.length).toBe(3);
  });

  test("a chain for another anchor", async () => {
    const room = await Room.create();
    const other = await Room.create();
    // The door offers a room the arrival did not come for: nothing is
    // answered.
    const early = await other.arrival("Early");
    await expect(
      other.admit(early, { room: { anchor: room.view.anchor } }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    expect(early.seen.answered).toBe(0);
    // A coordinator that names the expected anchor and serves another
    // room's chain fails where the chain is read, at its founding record.
    const late = await member("Late");
    const grant = await authorizeRollingJoin(
      other.view,
      late.card,
      other.founder.signer,
      other.view.door!.epoch,
    );
    const link = {
      guest: late,
      welcome: {
        genesis: other.chain.genesis,
        epoch: other.view.epoch,
        head: other.view.head,
        grant,
        fresh: await other.fresh(),
      },
      page: (request: DynamicFrame) => historyPage(other.chain, request),
      door: other.door(),
    };
    const invite = {
      anchor: other.view.anchor,
      head: other.view.head,
      groupId: other.view.roomId,
      coordinator: other.host(),
    };
    await admitOverLink({ ...link, invite });
    await expect(
      admitOverLink({
        ...link,
        invite: { ...invite, anchor: room.view.anchor },
      }),
    ).rejects.toThrow();
    // The right chain under another room's id is not this room either:
    // the door's holder vouched for something the chain does not show.
    await expect(
      admitOverLink({ ...link, invite: { ...invite, groupId: randomHex(16) } }),
    ).rejects.toBeInstanceOf(DoorSquatted);
    await expect(
      admitOverLink({
        ...link,
        door: undefined,
        invite: { ...invite, groupId: randomHex(16) },
      }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  });

  test("a stale door, for a newcomer; a returning seat still comes back", async () => {
    const room = await Room.sized(3);
    const [, staying, leaving] = [...room.devices.values()];
    // A seat is paused, then another member leaves for good.
    const stored = room.view;
    await room.certify(
      await rollingDeparture(room.view, staying.card.identity, true),
      () => ({ disconnectedMember: staying.card.identity }),
      [staying.card.identity],
    );
    const before = await room.fresh();
    await room.certify(
      await rollingDeparture(room.view, leaving.card.identity),
      (id) =>
        id === leaving.card.identity
          ? { selfDeparture: true }
          : { disconnectedMember: leaving.card.identity },
    );
    room.devices.delete(leaving.card.identity);
    expect(room.view.doorStale).toBe(true);
    // The coordinator cannot grant through the stale door.
    const newcomer = await room.arrival("Newcomer");
    await expect(room.admit(newcomer)).rejects.toThrow();
    // A coordinator that grants without naming the door, with signatures
    // members made before the departure, is refused by the newcomer.
    const at = {
      verified: room.view,
      roomId: room.view.roomId,
      head: room.view.head,
      peer: room.host(),
      door: room.door(),
      fresh: before,
    };
    await expect(
      verifyAdmissionHead({ ...at, grant: {}, returning: false }),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    await expect(
      verifyAdmissionHead({
        ...at,
        grant: { door: room.view.door!.epoch },
        returning: false,
      }),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    // The paused seat returns through the same door: its seat is its
    // authority, and the head extends the chain it stored.
    const back = await room.arrival("Back", { guest: staying, stored });
    await room.admit(back, returning(stored, staying));
    expect(room.view.members.map((m) => m.identity)).toContain(
      staying.card.identity,
    );
    expect(room.view.paused ?? []).toEqual([]);
  });

  test("a head that forks from, or precedes, a returning member's stored chain", async () => {
    // Two certified histories of one room exist only when a majority signs
    // twice at one height, which a member's voting journal refuses. The
    // second history here is voted in another process holding the same keys.
    const [founder, second] = await Promise.all([
      keyed("Founder"),
      keyed("Second"),
    ]);
    const room = await Room.create(founder.device);
    await room.join("Second", second.device);
    const fork: RollingChain = structuredClone(room.chain);
    const shared = room.view;
    fork.certificates.push(
      ...(await elsewhere({
        chain: fork,
        members: [founder, second].map(({ device, keys }) => ({
          card: device.card,
          keys,
        })),
      })),
    );
    // The room moves on one way; the member's stored chain went another.
    // Each added a member and seated it: two changes past the shared head.
    await room.join("In the room");
    const stored = await verifyRollingChain(fork);
    expect(stored.epoch).toBe(shared.epoch + 2);
    expect(stored.epoch).toBe(room.view.epoch);
    expect(stored.head).not.toBe(room.view.head);
    expect(stored.members).toHaveLength(room.view.members.length);
    // Same height, another head: refused before a page is asked for.
    expect(
      () => new HistorySuffix(stored, room.view.head, room.view.epoch),
    ).toThrow("Invalid room history cursor");
    // The room is longer: its history does not continue the stored head,
    // so the coordinator has no page for it, and a page for the shared
    // prefix is refused by the member.
    await room.join("Later");
    const suffix = new HistorySuffix(stored, room.view.head, room.view.epoch);
    expect(historyPage(room.chain, suffix.request())).toBeUndefined();
    const prefix = new HistorySuffix(shared, room.view.head, room.view.epoch);
    const page = historyPage(room.chain, prefix.request())!;
    await expect(suffix.accept(page)).rejects.toThrow(
      "Invalid group history page",
    );
    // A head behind the stored one.
    expect(() => new HistorySuffix(stored, shared.head, shared.epoch)).toThrow(
      "Invalid room history cursor",
    );
  });

  test("a replayed attestation: an old head's, or an old one of this head", async () => {
    const room = await Room.sized(3);
    const old = await room.fresh();
    await verifyDoorFreshness(room.view, old);
    // The room changes: signatures over the head before count for nothing.
    await room.join("Fourth");
    await expect(verifyDoorFreshness(room.view, old)).rejects.toBeInstanceOf(
      DoorNotCurrent,
    );
    // Signed nine minutes ago: past three minutes and five of skew.
    const aged = await room.fresh(Date.now() - 9 * 60_000);
    await expect(verifyDoorFreshness(room.view, aged)).rejects.toBeInstanceOf(
      DoorNotCurrent,
    );
    await verifyDoorFreshness(room.view, await room.fresh());
    // A removed member signs its old head today; the others moved on.
    const removed = [...room.devices.values()].at(-1)!;
    const before = room.view;
    await room.certify(
      await rollingDeparture(room.view, removed.card.identity, true),
      () => ({ disconnectedMember: removed.card.identity }),
      [removed.card.identity],
    );
    await expect(
      verifyDoorFreshness(before, [
        await signDoorFreshness(before, removed.signer),
      ]),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
  });

  test("half the members, rounded up: one offline member closes no door", async () => {
    const two = await Room.sized(2);
    expect(doorQuorum(two.view)).toBe(1);
    await verifyDoorFreshness(two.view, (await two.fresh())!.slice(0, 1));
    const five = await Room.sized(5);
    expect(doorQuorum(five.view)).toBe(3);
    const all = (await five.fresh())!;
    await verifyDoorFreshness(five.view, all.slice(0, 3));
    await expect(
      verifyDoorFreshness(five.view, all.slice(0, 2)),
    ).rejects.toBeInstanceOf(DoorNotCurrent);
    // The coordinator's book: the newest of each member of its head.
    const book = new DoorFreshnessBook();
    expect(book.attestation(five.view)).toBeUndefined();
    const outsider = await member("Outsider");
    expect(
      await book.add(
        five.view,
        await signDoorFreshness(five.view, outsider.signer),
      ),
    ).toBe(false);
    const ready = book.ready(five.view, AbortSignal.timeout(2000));
    for (const signature of all.slice(0, 3))
      await book.add(five.view, signature);
    expect((await ready).length).toBe(3);
    await verifyDoorFreshness(five.view, book.attestation(five.view));
  });

  test("a door that is not the head's: another key signed the hello", async () => {
    const room = await Room.create();
    const arrival = await room.arrival("Arrival");
    // Someone that knows the words sat between the arrival and the door:
    // its hello was signed with a key the room never certified.
    await expect(
      room.admit(arrival, {
        door: {
          locatorCommitment: room.words.locatorCommitment,
          doorKey: crypto
            .getRandomValues(new Uint8Array(32))
            .toBase64(BASE64URL),
        },
      }),
    ).rejects.toBeInstanceOf(DoorSquatted);
    expect(room.view.members.length).toBe(1);
  });
});

describe("who an arrival answers", () => {
  /** A room of three whose founder handed the room to another member. */
  async function handedOver(retain = true) {
    const room = await Room.sized(3);
    const founder = room.founder;
    const known = {
      anchor: room.view.anchor,
      groupId: room.view.roomId,
      head: room.view.head,
      coordinator: room.view.host,
    };
    const successor = [...room.devices.values()].find(
      (d) => d.card.identity !== room.view.host,
    )!;
    const stored = room.view;
    await handOff(room, successor.card.identity, retain);
    const request = {
      t: "request" as const,
      kind: "join" as const,
      knows: { coordinator: known.coordinator, head: known.head },
    };
    return { room, founder, successor, known, request, stored };
  }

  test("a typed arrival answers the coordinator the hello names, and the chain then decides", async () => {
    const room = await Room.sized(2);
    const impostor = [...room.devices.values()].find(
      (d) => d.card.identity !== room.view.host,
    )!;
    // A holder with the door key names itself as the coordinator. A typed
    // arrival knows nothing else and answers it (the holder decides who
    // receives its description); the chain then shows another coordinator,
    // and that is a squat.
    const typed = await room.arrival("Typed");
    await expect(room.admit(typed, { impostor })).rejects.toBeInstanceOf(
      DoorSquatted,
    );
    expect(typed.seen.answered).toBe(1);
    expect(room.view.members.length).toBe(2);
  });

  test("a link arrival answers a successor only once the room proved it", async () => {
    const { room, known, request } = await handedOver();
    const proven = await room.arrival("Proven");
    await room.admit(proven, { request, room: known });
    expect(room.view.members.map((m) => m.identity)).toContain(
      proven.guest.card.identity,
    );
    // An impostor claims to be the successor, with the real chain: the
    // chain certifies someone else, and nothing is answered.
    const impostor = [...room.devices.values()].find(
      (d) =>
        d.card.identity !== room.view.host &&
        room.view.members.some((m) => m.identity === d.card.identity),
    )!;
    const fooled = await room.arrival("Not fooled");
    await expect(
      room.admit(fooled, { request, room: known, impostor }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    expect(fooled.seen.answered).toBe(0);
  }, 60_000);

  test("an unproven successor gets nothing: the link is too old", async () => {
    const { room, known, request } = await handedOver();
    // The coordinator has no proof to carry (it is larger than a door
    // carries, or nobody signed its head recently).
    room.proof = async () => undefined;
    const none = await room.arrival("None");
    const refused = room.admit(none, { request, room: known });
    await expect(refused).rejects.toBeInstanceOf(LinkTooOld);
    await expect(refused).rejects.toThrow(
      "This link is too old for this room. Ask for a new link.",
    );
    expect(none.seen.answered).toBe(0);
    // A holder that strips the proof's announcement from the offer: the
    // coordinator learns, sealed, that the arrival saw another offer than
    // it sent, and ends the exchange before the arrival is handed any.
    room.proof = async (from) =>
      packSuccessorProof(room.chain, await room.fresh(), from);
    const stripped = await room.arrival("Stripped");
    await expect(
      room.admit(stripped, {
        request,
        room: known,
        tamper: ({ proof: _, ...offer }) => offer,
      }),
    ).rejects.toThrow();
    expect(stripped.seen.answered).toBe(0);
    // A holder that drops a piece: the proof never completes.
    const dropped = await room.arrival("Dropped");
    let pieces = 0;
    await expect(
      room.admit(dropped, {
        request,
        room: known,
        relay: (message) =>
          message[0] === 1 && pieces++ === 0 ? undefined : message,
      }),
    ).rejects.toBeInstanceOf(LinkTooOld);
    expect(dropped.seen.answered).toBe(0);
    // An arrival that did not say whom it knows is offered no proof, and
    // still refuses a coordinator that is not its link's.
    const silent = await room.arrival("Silent");
    await expect(room.admit(silent, { room: known })).rejects.toBeInstanceOf(
      LinkTooOld,
    );
    expect(silent.seen.answered).toBe(0);
    expect(room.view.members.length).toBe(2);
  }, 60_000);

  test("a proof larger than one record travels in pieces and is verified whole", async () => {
    // Post-quantum identities make even a short history large.
    const room = await Room.create(await postQuantumMember("Founder"));
    const second = await room.join("Second", await postQuantumMember("Second"));
    await room.join("Third", await postQuantumMember("Third"));
    const known = {
      anchor: room.view.anchor,
      groupId: room.view.roomId,
      head: room.view.head,
      coordinator: room.view.host,
    };
    await handOff(room, second.card.identity);
    const from = { head: known.head, stored: false };
    const proof = (await room.proof(from))!;
    expect(proof.length).toBeGreaterThan(PROOF_PIECE_BYTES);
    expect(proof.length).toBeLessThanOrEqual(SUCCESSOR_PROOF_BYTES);
    const arrival = await room.arrival("Arrival");
    const seen: number[] = [];
    await room.admit(arrival, {
      request: {
        t: "request",
        kind: "join",
        knows: { coordinator: known.coordinator, head: known.head },
      },
      room: known,
      relay: (message) => {
        if (message[0] === 1) seen.push(message.length);
        return message;
      },
    });
    expect(seen.length).toBe(Math.ceil(proof.length / PROOF_PIECE_BYTES));
    expect(Math.max(...seen)).toBeLessThanOrEqual(2 + PROOF_PIECE_BYTES);
    expect(room.view.members.map((m) => m.identity)).toContain(
      arrival.guest.card.identity,
    );
    // One altered byte in one piece: refused, nothing answered.
    const altered = await room.arrival("Altered");
    await expect(
      room.admit(altered, {
        request: {
          t: "request",
          kind: "join",
          knows: { coordinator: known.coordinator, head: known.head },
        },
        room: known,
        relay: (message) => {
          if (message[0] !== 1 || message[1] !== 1) return message;
          const copy = Uint8Array.from(message);
          copy[40] ^= 1;
          return copy;
        },
      }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    expect(altered.seen.answered).toBe(0);
    // A history too long for a door: no proof is made, and the arrival is
    // told its link is too old instead of being sent on unproven.
    for (let i = 0; i < 20; i++)
      await room.certify(await rollingInvitation(room.view, randomHex(64)));
    expect(await room.proof(from)).toBeUndefined();
    const late = await room.arrival("Late");
    await expect(
      room.admit(late, {
        request: {
          t: "request",
          kind: "join",
          knows: { coordinator: known.coordinator, head: known.head },
        },
        room: known,
      }),
    ).rejects.toBeInstanceOf(LinkTooOld);
    expect(late.seen.answered).toBe(0);
  }, 120_000);

  test("a removed coordinator that replays the changes that elected it is refused", async () => {
    const { room, founder, successor, known, stored } = await handedOver();
    // The room, as the first successor led it, and its members' signatures
    // from then.
    const then = room.view;
    const prefix = structuredClone(room.chain);
    const signedThen = await room.fresh();
    // It is replaced in turn, and removed for good.
    const third = [...room.devices.values()].find(
      (d) =>
        d.card.identity !== successor.card.identity &&
        room.view.members.some((m) => m.identity === d.card.identity),
    )!;
    await handOff(room, third.card.identity, false);
    const offered = {
      head: then.head,
      coordinator: then.members.find((m) => m.identity === then.host)!,
    };
    const position = { ...known, anchor: known.anchor };
    const from = { head: known.head, stored: false };
    // With the signatures of that time, now aged past the window.
    const aged = (await packSuccessorProof(prefix, signedThen, from))!;
    await verifySuccessorProof(aged, position, offered);
    await expect(
      verifySuccessorProof(aged, position, offered, Date.now() + 9 * 60_000),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // With its own signature of today: one of two members' is not enough
    // when the other moved on. (In a room of two it alone is half.)
    expect(doorQuorum(then)).toBe(1);
    const larger = await handedOverLarger();
    await expect(
      verifySuccessorProof(larger.proof, larger.known, larger.offered),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // No signatures at all: no proof is made.
    expect(await packSuccessorProof(prefix, [], from)).toBeUndefined();
    expect(await packSuccessorProof(prefix, undefined, from)).toBeUndefined();
    // The same for a returning member that stored the founder's room: the
    // changes since its head verify with the signatures of that time, and
    // no longer once those aged.
    const kept = (await packSuccessorProof(prefix, signedThen, {
      head: stored.head,
      stored: true,
    }))!;
    const returns = { ...position, view: stored };
    await verifySuccessorProof(kept, returns, offered);
    await expect(
      verifySuccessorProof(kept, returns, offered, Date.now() + 9 * 60_000),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // A proof made for a newcomer is not one for a member that holds a
    // view, nor the other way round.
    await expect(
      verifySuccessorProof(aged, returns, offered),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    await expect(
      verifySuccessorProof(kept, position, offered),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    void founder;
    void successor;
  }, 60_000);
  /** Four members; the first successor signs its old head alone today. */
  async function handedOverLarger() {
    const room = await Room.sized(4);
    const known = {
      anchor: room.view.anchor,
      head: room.view.head,
      coordinator: room.view.host,
    };
    const successor = [...room.devices.values()].find(
      (d) => d.card.identity !== room.view.host,
    )!;
    await handOff(room, successor.card.identity);
    const then = room.view;
    expect(doorQuorum(then)).toBe(2);
    return {
      known,
      offered: {
        head: then.head,
        coordinator: then.members.find((m) => m.identity === then.host)!,
      },
      proof: (await packSuccessorProof(
        structuredClone(room.chain),
        [await signDoorFreshness(then, successor.signer)],
        { head: known.head, stored: false },
      ))!,
    };
  }

  test("the coordinator is followed through every change that moves it", async () => {
    // A handoff that keeps the old coordinator's seat, an election after
    // the coordinator was lost for good, and a standby's delegated handoff
    // in a room of two.
    const room = await Room.sized(4);
    const hosts = [room.view.host];
    const known = {
      anchor: room.view.anchor,
      head: room.view.head,
      coordinator: room.view.host,
    };
    const next = () =>
      [...room.devices.values()].find(
        (d) =>
          !hosts.includes(d.card.identity) &&
          room.view.members.some((m) => m.identity === d.card.identity),
      )!;
    await handOff(room, next().card.identity, true);
    hosts.push(room.view.host);
    await handOff(room, next().card.identity, false);
    hosts.push(room.view.host);
    await rotate(room);
    const check = async () => {
      const view = room.view;
      const proven = await verifySuccessorProof(
        (await room.proof({ head: known.head, stored: false }))!,
        known,
        { head: view.head, coordinator: room.host() },
      );
      expect(proven.view.host).toBe(view.host);
    };
    await check();
    // Only a handoff moves the coordinator: it cannot be removed otherwise.
    await expect(rollingDeparture(room.view, room.view.host)).rejects.toThrow();
    // A room of two: the standby takes over with the coordinator's
    // delegation instead of its vote.
    const pair = await Room.sized(2);
    const first = pair.view.host;
    const standby = [...pair.devices.values()].find(
      (d) => d.card.identity !== first,
    )!;
    const pairKnown = {
      anchor: pair.view.anchor,
      head: pair.view.head,
      coordinator: first,
    };
    const delegation = await signRollingStandby(
      pair.view,
      pair.founder.signer,
      true,
    );
    const handoff = await rollingHandoff(
      pair.view,
      standby.card.identity,
      true,
    );
    const certificate = await certifyRollingChange(
      pair.view,
      handoff,
      [
        await standby.voter.vote(pair.view, handoff, {
          hostDisconnected: true,
        }),
      ],
      delegation,
    );
    pair.chain.certificates.push(certificate);
    pair.view = await applyRollingCertificate(pair.view, certificate);
    expect(pair.view.host).toBe(standby.card.identity);
    const proven = await verifySuccessorProof(
      (await pair.proof({ head: pairKnown.head, stored: false }))!,
      pairKnown,
      { head: pair.view.head, coordinator: pair.host() },
    );
    expect(proven.view.host).toBe(standby.card.identity);
    // An invitation that names a coordinator at a head it did not
    // coordinate is not on the chain, whatever changed since.
    await expect(
      verifySuccessorProof(
        (await room.proof({ head: known.head, stored: false }))!,
        { ...known, coordinator: hosts[1] },
        { head: room.view.head, coordinator: room.host() },
      ),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  }, 60_000);

  test("a returning member answers its stored coordinator, or a proven successor", async () => {
    const room = await Room.sized(4);
    const [, staying, other] = [...room.devices.values()];
    const stored = room.view;
    await room.certify(
      await rollingDeparture(room.view, staying.card.identity, true),
      () => ({ disconnectedMember: staying.card.identity }),
      [staying.card.identity],
    );
    // Its stored coordinator still coordinates: no proof is asked for.
    const same = await room.arrival("Same", { guest: staying, stored });
    await room.admit(same, returning(stored, staying));
    expect(room.view.members.map((m) => m.identity)).toContain(
      staying.card.identity,
    );
    // It is paused again, and the coordinator changes while it is away.
    const before = room.view;
    await room.certify(
      await rollingDeparture(room.view, staying.card.identity, true),
      () => ({ disconnectedMember: staying.card.identity }),
      [staying.card.identity],
    );
    await handOff(room, other.card.identity);
    // The successor proves itself from the head the member stored, and
    // the member returns to it.
    const back = await room.arrival("Back", { guest: staying, stored: before });
    const pieces: number[] = [];
    await room.admit(back, {
      ...returning(before, staying),
      relay: (message) => {
        if (message[0] === 1) pieces.push(message.length);
        return message;
      },
    });
    expect(pieces.length).toBe(1);
    expect(room.view.members.map((m) => m.identity)).toContain(
      staying.card.identity,
    );
    // Without the proof it sends nothing.
    await room.certify(
      await rollingDeparture(room.view, staying.card.identity, true),
      () => ({ disconnectedMember: staying.card.identity }),
      [staying.card.identity],
    );
    room.proof = async () => undefined;
    const again = await room.arrival("Again", {
      guest: staying,
      stored: before,
    });
    await expect(
      room.admit(again, returning(before, staying)),
    ).rejects.toBeInstanceOf(LinkTooOld);
    expect(again.seen.answered).toBe(0);
    // A coordinator with the stored identity and another certificate.
    room.proof = async (from) =>
      packSuccessorProof(room.chain, await room.fresh(), from);
    const current = room.view;
    room.coordinator = { ...room.host(), fingerprint: randomHex(32) };
    const swapped = await room.arrival("Swapped", {
      guest: staying,
      stored: current,
    });
    await expect(
      room.admit(swapped, returning(current, staying)),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    expect(swapped.seen.answered).toBe(0);
  }, 60_000);

  test("a successor's proof: the invitation must lie on the chain it shows", async () => {
    const { room, successor, known } = await handedOver();
    const from = { head: known.head, stored: false };
    const proof = (await room.proof(from))!;
    const offered = { head: room.view.head, coordinator: room.host() };
    expect((await verifySuccessorProof(proof, known, offered)).view.host).toBe(
      successor.card.identity,
    );
    for (const wrong of [
      // A head the chain never passed through.
      { ...known, head: randomHex(64) },
      // A coordinator that did not coordinate at that head.
      { ...known, coordinator: successor.card.identity },
      // Another room's anchor.
      { ...known, anchor: randomHex(64) },
    ])
      await expect(
        verifySuccessorProof(proof, wrong, offered),
      ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // Another head or another coordinator than the one that offers.
    await expect(
      verifySuccessorProof(proof, known, { ...offered, head: known.head }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    await expect(
      verifySuccessorProof(proof, known, {
        ...offered,
        coordinator: { ...offered.coordinator, fingerprint: randomHex(32) },
      }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // Another room's chain.
    const other = await handedOver();
    await expect(
      verifySuccessorProof(
        (await other.room.proof({ head: other.known.head, stored: false }))!,
        known,
        offered,
      ),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // Truncated or oversized input never reaches the chain verifier.
    await expect(
      verifySuccessorProof(proof.subarray(0, 40), known, offered),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    await expect(
      verifySuccessorProof(
        new Uint8Array(SUCCESSOR_PROOF_BYTES + 1),
        known,
        offered,
      ),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  }, 60_000);
});

describe("a room with post-quantum identities and a long history", () => {
  test("admits through the door: the chain travels over the link, not the knock", async () => {
    const room = await Room.create(await postQuantumMember("Founder"));
    for (const name of ["Second", "Third", "Fourth"])
      await room.join(name, await postQuantumMember(name));
    const old = { head: room.view.head, stored: false };
    // A long history: the room's invitation changes forty times.
    for (let i = 0; i < 40; i++)
      await room.certify(await rollingInvitation(room.view, randomHex(64)));
    const bytes = JSON.stringify(room.chain).length;
    // Far more than one knock carries each way (256 KiB), and more than a
    // successor's proof may take, even from the head before those changes.
    expect(bytes).toBeGreaterThan(1024 * 1024);
    expect(await room.proof(old)).toBeUndefined();
    const arrival = await room.arrival("Arrival");
    await room.admit(arrival);
    expect(room.view.members.map((m) => m.identity)).toContain(
      arrival.guest.card.identity,
    );
    expect(doorHolders(room.view)).toContain(arrival.guest.card.identity);
    // The door after a rotation, with an SLH-DSA member in the room too.
    await room.join(
      "Fifth",
      await postQuantumMember("Fifth", "SLH-DSA-SHA2-192s"),
    );
    const door = await rotate(room);
    const next = await room.arrival("Next");
    await room.admit(next, { door });
    expect(room.view.members.length).toBe(7);
  }, 120_000);
});

describe("a successor's proof starts at the head a link names", () => {
  const inflate = async (proof: Uint8Array) =>
    JSON.parse(
      await new Response(
        new Blob([Uint8Array.from(proof)])
          .stream()
          .pipeThrough(new DecompressionStream("deflate-raw")),
      ).text(),
    ) as {
      genesis?: unknown;
      start?: { change: string; state: unknown[] };
      certificates: RollingCertificate[];
      fresh: unknown[];
    };
  const deflate = async (value: unknown) =>
    new Uint8Array(
      await new Response(
        new Blob([JSON.stringify(value)])
          .stream()
          .pipeThrough(new CompressionStream("deflate-raw")),
      ).arrayBuffer(),
    );

  test("a room of four post-quantum members proves its successor, whatever came before the link", async () => {
    const room = await Room.create(await postQuantumMember("Founder"));
    const second = await room.join("Second", await postQuantumMember("Second"));
    for (const name of ["Third", "Fourth"])
      await room.join(name, await postQuantumMember(name));
    // A history before the link is made: from the founding record these
    // changes alone are more than a door carries.
    for (let i = 0; i < 12; i++)
      await room.certify(await rollingInvitation(room.view, randomHex(64)));
    expect((await deflate(room.chain)).length).toBeGreaterThan(
      SUCCESSOR_PROOF_BYTES,
    );
    const known = {
      anchor: room.view.anchor,
      groupId: room.view.roomId,
      head: room.view.head,
      coordinator: room.view.host,
    };
    await handOff(room, second.card.identity);
    const proof = (await room.proof({ head: known.head, stored: false }))!;
    expect(proof.length).toBeLessThan(SUCCESSOR_PROOF_BYTES);
    const plain = await inflate(proof);
    expect(plain.genesis).toBeUndefined();
    expect(plain.certificates.length).toBe(1);
    const proven = await verifySuccessorProof(proof, known, {
      head: room.view.head,
      coordinator: room.host(),
    });
    expect(proven.view.host).toBe(second.card.identity);
    expect(proven.view.head).toBe(room.view.head);
    // A proof too large with every member's signature carries only the
    // newest that make a quorum, and still verifies.
    const offered = { head: room.view.head, coordinator: room.host() };
    const fresh = (await room.fresh())!.reverse();
    const quorum = doorQuorum(room.view);
    expect(quorum).toBeLessThan(fresh.length);
    const whole = (await packSuccessorProof(room.chain, fresh, {
      head: known.head,
      stored: false,
      quorum,
    }))!;
    expect((await inflate(whole)).fresh.length).toBe(fresh.length);
    const tight = (await packSuccessorProof(
      room.chain,
      fresh,
      { head: known.head, stored: false, quorum },
      whole.length - 1,
    ))!;
    expect((await inflate(tight)).fresh).toEqual(fresh.slice(0, quorum));
    await verifySuccessorProof(tight, known, offered);
    // One signature fewer than a quorum is never a proof.
    const short = await deflate({
      ...(await inflate(tight)),
      fresh: fresh.slice(0, quorum - 1),
    });
    await expect(
      verifySuccessorProof(short, known, offered),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    // Through the door: the arrival answers the successor and is admitted.
    const arrival = await room.arrival("Arrival");
    await room.admit(arrival, {
      request: {
        t: "request",
        kind: "join",
        knows: { coordinator: known.coordinator, head: known.head },
      },
      room: known,
    });
    expect(arrival.seen.answered).toBe(1);
    expect(room.view.members.map((m) => m.identity)).toContain(
      arrival.guest.card.identity,
    );
  }, 120_000);

  test("a tampered state, a state for another head and a skipped change are refused", async () => {
    const room = await Room.sized(3);
    const founded = {
      anchor: room.view.anchor,
      head: room.view.anchor,
      coordinator: room.view.host,
    };
    const earlier = { ...founded, head: room.view.head };
    await room.certify(await rollingInvitation(room.view, randomHex(64)));
    const known = { ...founded, head: room.view.head };
    const successor = [...room.devices.values()].find(
      (d) => d.card.identity !== room.view.host,
    )!;
    await handOff(room, successor.card.identity);
    await room.certify(await rollingInvitation(room.view, randomHex(64)));
    const offered = { head: room.view.head, coordinator: room.host() };
    const at = (position: { head: string }) =>
      room.proof({ head: position.head, stored: false });
    const proof = (await at(known))!;
    await verifySuccessorProof(proof, known, offered);
    const plain = await inflate(proof);
    expect(plain.certificates.length).toBe(2);
    // The same room from the head before, and from its founding record.
    await verifySuccessorProof((await at(earlier))!, earlier, offered);
    const first = await inflate((await at(founded))!);
    expect(first.start).toBeUndefined();
    expect(first.certificates.length).toBe(room.chain.certificates.length);
    await verifySuccessorProof((await at(founded))!, founded, offered);

    const refused = async (
      change: (copy: Awaited<ReturnType<typeof inflate>>) => void,
      position = known,
    ) => {
      const copy = structuredClone(plain);
      change(copy);
      await expect(
        verifySuccessorProof(await deflate(copy), position, offered),
      ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    };
    const outsider = await member("Outsider");
    // Unpacked and packed again, the proof still verifies: what follows is
    // refused for what was changed in it.
    await verifySuccessorProof(await deflate(plain), known, offered);
    // A tampered state: the successor made coordinator at the link's head,
    // an outsider seated there, a member's certificate swapped.
    await refused((copy) => (copy.start!.state[3] = successor.card.identity));
    await refused((copy) =>
      (copy.start!.state[4] as unknown[]).push([
        outsider.card.identity,
        outsider.card.fingerprint,
        "",
      ]),
    );
    await refused(
      (copy) =>
        ((copy.start!.state[4] as string[][])[1][1] =
          outsider.card.fingerprint),
    );
    await refused((copy) => (copy.start!.change = randomHex(64)));
    // A state for another head: the earlier head's, shown for this one,
    // and this proof shown to a link that names the earlier head.
    const before = await inflate((await at(earlier))!);
    await refused((copy) => (copy.start = before.start));
    await refused((copy) => (copy.start!.state = before.start!.state));
    await refused(() => {}, earlier);
    await refused(() => {}, { ...known, coordinator: successor.card.identity });
    await refused(() => {}, { ...known, anchor: randomHex(64) });
    // A skipped change, changes out of order, and one applied twice.
    await refused((copy) => copy.certificates.shift());
    await refused((copy) => copy.certificates.reverse());
    await refused((copy) => copy.certificates.unshift(copy.certificates[0]));
    // With the handoff left out, the chain it shows never certifies the
    // one that offers.
    await refused((copy) => copy.certificates.splice(0, 2));
    // Neither a start nor a founding record, both, or anything else.
    await refused((copy) => delete copy.start);
    await refused((copy) => (copy.genesis = room.chain.genesis));
    await refused((copy) => Object.assign(copy, { more: 1 }));
    // A returning member's proof with a change skipped.
    const stored = await verifyRollingChain(
      {
        genesis: room.chain.genesis,
        certificates: room.chain.certificates.slice(0, -2),
      },
      known.anchor,
      known.head,
    );
    const returning = { ...known, view: stored };
    const kept = (await room.proof({ head: known.head, stored: true }))!;
    await verifySuccessorProof(kept, returning, offered);
    const keptPlain = await inflate(kept);
    expect(keptPlain.start).toBeUndefined();
    keptPlain.certificates.shift();
    await expect(
      verifySuccessorProof(await deflate(keptPlain), returning, offered),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  }, 60_000);
});
