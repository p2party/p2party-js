/**
 * One admission, several carriers. A door (typed words and PIN, or one
 * derived from a link) only carries the signalling of a newcomer's first
 * link; the room's one admission runs over that link: the certified chain
 * from the anchor, the coordinator, the door record at the head and its
 * freshness. These tests run that admission with the functions the
 * transport runs (tests/room/support/doorRoom.ts, `admitOverLink`).
 */
import { wasmBinary } from "./support/environment";
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import {
  generateContactSigningKey,
  generateSessionIdentity,
} from "../../src/session";
import type { DynamicFrame } from "../../src/room/dynamicGroupWire";
import { nativeContactProvider } from "../../src/room/signing";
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
  signDoorConsent,
  verifyRollingChain,
  type RollingCertificate,
  type RollingChain,
} from "../../src/room/rollingGroupMembership";
import type { ForkRequest } from "./support/forkWorker";
import {
  DoorCoordinatorUnproven,
  DoorNotCurrent,
  DoorSquatted,
} from "../../src/room/connectionProblems";
import {
  doorQuorum,
  DoorFreshnessBook,
  signDoorFreshness,
  verifyDoorFreshness,
} from "../../src/room/doorFreshness";
import {
  packSuccessorProof,
  SUCCESSOR_PROOF_BYTES,
  verifyAdmissionHead,
  verifySuccessorProof,
} from "../../src/room/linkAdmission";
import { HistorySuffix, historyPage } from "../../src/room/dynamicGroupHistory";
import { BASE64URL } from "../../src/room/doorSignaling";
import { admitOverLink, Room } from "./support/doorRoom";
import { member, randomHex, type Device } from "./support/rollingGroup";

const dir = new URL("../../src/room/", import.meta.url);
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
/** One more certified change on `chain`, voted in another process that
 * holds the members' keys (tests/room/support/forkWorker.ts). */
function elsewhere(request: ForkRequest): Promise<RollingCertificate> {
  const worker = new Worker(
    new URL("./support/forkWorker.ts", import.meta.url).href,
  );
  return new Promise<RollingCertificate>((resolve, reject) => {
    worker.onmessage = ({ data }: MessageEvent) =>
      "error" in data ? reject(Error(String(data.error))) : resolve(data);
    worker.onerror = (event) => reject(Error(event.message));
    worker.postMessage(request);
  }).finally(() => worker.terminate());
}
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
/** The coordinator leaves its seat to `successor`, which the others elect. */
async function handOff(room: Room, successor: string, retain = true) {
  const leaving = room.view.host;
  await room.certify(
    rollingHandoff(room.view, successor, retain),
    () => ({ hostDisconnected: true }),
    [leaving],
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
      request: { t: "request", kind: "join", knows: room.view.host },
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
    // The right chain under another room's id is not this room either.
    await expect(
      admitOverLink({ ...link, invite: { ...invite, groupId: randomHex(16) } }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
  });

  test("a stale door, for a newcomer; a returning seat still comes back", async () => {
    const room = await Room.sized(3);
    const [, staying, leaving] = [...room.devices.values()];
    // A seat is paused, then another member leaves for good.
    const stored = room.view;
    await room.certify(
      rollingDeparture(room.view, staying.card.identity, true),
      () => ({ disconnectedMember: staying.card.identity }),
      [staying.card.identity],
    );
    const before = await room.fresh();
    await room.certify(
      rollingDeparture(room.view, leaving.card.identity),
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
    await room.admit(back, {
      request: { t: "request", kind: "return", seat: staying.card.identity },
    });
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
      await elsewhere({
        chain: fork,
        members: [founder, second].map(({ device, keys }) => ({
          card: device.card,
          keys,
        })),
      }),
    );
    // The room moves on one way; the member's stored chain went another.
    await room.join("In the room");
    const stored = await verifyRollingChain(fork);
    expect(stored.epoch).toBe(room.view.epoch);
    expect(stored.head).not.toBe(room.view.head);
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
      rollingDeparture(room.view, removed.card.identity, true),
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
  test("a substituted coordinator is caught over the link", async () => {
    const room = await Room.sized(2);
    const impostor = [...room.devices.values()].find(
      (d) => d.card.identity !== room.view.host,
    )!;
    // A holder with the door key offers itself as the coordinator. A typed
    // arrival answers it (it may learn the arrival's address), and the
    // chain then shows another coordinator.
    const typed = await room.arrival("Typed");
    await expect(room.admit(typed, { impostor })).rejects.toBeInstanceOf(
      DoorCoordinatorUnproven,
    );
    expect(typed.seen.answered).toBe(1);
    expect(room.view.members.length).toBe(2);
  });

  test("a link arrival answers a successor only once the chain proves it", async () => {
    const room = await Room.sized(3);
    const known = {
      anchor: room.view.anchor,
      groupId: room.view.roomId,
      head: room.view.head,
      coordinator: room.view.host,
    };
    const successor = [...room.devices.values()].find(
      (d) => d.card.identity !== room.view.host,
    )!;
    await handOff(room, successor.card.identity);
    const request = {
      t: "request" as const,
      kind: "join" as const,
      knows: known.coordinator,
    };
    // Proven inside the door session: admitted, with no warning.
    const proven = await room.arrival("Proven");
    let warned = 0;
    await room.admit(proven, {
      request,
      room: known,
      onUnproven: () => warned++,
    });
    expect(warned).toBe(0);
    expect(room.view.members.map((m) => m.identity)).toContain(
      proven.guest.card.identity,
    );
    // A proof that is not this room's chain: nothing is answered.
    const other = await Room.sized(2);
    const forged = (await packSuccessorProof(other.chain))!;
    const refused = await room.arrival("Refused");
    await expect(
      room.admit(refused, {
        request,
        room: known,
        tamper: (offer) => ({ ...offer, proof: forged.toBase64(BASE64URL) }),
      }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    expect(refused.seen.answered).toBe(0);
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
    room.coordinator = undefined;
    // No proof (it did not fit): the arrival is told, answers, and the
    // link's own check of the chain still admits it to the real room.
    const unproven = await room.arrival("Unproven");
    await room.admit(unproven, {
      request,
      room: known,
      onUnproven: () => warned++,
      tamper: ({ proof: _, ...offer }) => offer,
    });
    expect(warned).toBe(1);
    expect(room.view.members.map((m) => m.identity)).toContain(
      unproven.guest.card.identity,
    );
  }, 60_000);

  test("a successor's proof: the invitation must lie on the chain it shows", async () => {
    const room = await Room.sized(3);
    const founder = room.view.host;
    const invitedAt = room.view.head;
    const successor = [...room.devices.values()].find(
      (d) => d.card.identity !== founder,
    )!;
    await handOff(room, successor.card.identity);
    const proof = (await packSuccessorProof(room.chain))!;
    const offered = { head: room.view.head, coordinator: room.host() };
    const known = {
      anchor: room.view.anchor,
      head: invitedAt,
      coordinator: founder,
    };
    expect((await verifySuccessorProof(proof, known, offered)).host).toBe(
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
      verifySuccessorProof(proof, known, { ...offered, head: invitedAt }),
    ).rejects.toBeInstanceOf(DoorCoordinatorUnproven);
    await expect(
      verifySuccessorProof(proof, known, {
        ...offered,
        coordinator: { ...offered.coordinator, fingerprint: randomHex(32) },
      }),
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
  });
});

describe("a room with post-quantum identities and a long history", () => {
  test("admits through the door: the chain travels over the link, not the knock", async () => {
    const room = await Room.create(await postQuantumMember("Founder"));
    for (const name of ["Second", "Third", "Fourth"])
      await room.join(name, await postQuantumMember(name));
    // A long history: the room's invitation changes forty times.
    for (let i = 0; i < 40; i++)
      await room.certify(rollingInvitation(room.view, randomHex(64)));
    const bytes = JSON.stringify(room.chain).length;
    // Far more than one knock carries each way (256 KiB), and more than a
    // successor's proof may take.
    expect(bytes).toBeGreaterThan(1024 * 1024);
    expect(await packSuccessorProof(room.chain)).toBeUndefined();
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
