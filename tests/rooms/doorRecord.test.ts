import "./support/environment";
import { describe, expect, test } from "bun:test";
import {
  certify,
  group,
  member,
  randomHex,
  seat,
  type Device,
} from "./support/rollingGroup";
import {
  authorizeRollingJoin,
  createRollingGenesis,
  doorHolders,
  DOOR_RECORD_SUITE,
  DoorSuiteUnknown,
  foundingDoor,
  nextDoor,
  proveRollingJoin,
  rollingDoor,
  signDoorConsent,
  verifyRollingChain,
  verifyRollingProposal,
  type RollingChain,
  type RollingProposal,
  type RollingView,
} from "../../src/rooms/rollingGroupMembership";

const key = () =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");

/** The room adds a door entrant: it is arriving until it is seated. */
async function addThroughDoor(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  guest: Device,
  holdDoor = true,
) {
  const host = devices.find((d) => d.card.identity === view.host)!;
  const grant = await authorizeRollingJoin(
    view,
    guest.card,
    host.signer,
    view.door?.epoch,
  );
  const p = await proveRollingJoin(view, grant, guest.signer, holdDoor);
  return certify(chain, view, devices, p);
}
/** A door entrant joins: added through the door, then seated. */
async function admitThroughDoor(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  guest: Device,
  holdDoor = true,
) {
  const added = await addThroughDoor(chain, view, devices, guest, holdDoor);
  return seat(chain, added, devices, guest);
}
/** An open door that `opener` turns on, with its consent. */
async function opened(
  view: RollingView,
  opener: Device,
  fields: { locatorCommitment?: string; doorKey?: string } = {},
) {
  const door = {
    state: "on" as const,
    locatorCommitment: fields.locatorCommitment ?? randomHex(64),
    doorKey: fields.doorKey ?? key(),
    by: opener.card.identity,
  };
  return rollingDoor(
    view,
    door,
    await signDoorConsent(view, nextDoor(view, door), opener.signer),
  );
}

describe("the room's certified door record", () => {
  test("a founding door is certified in the genesis and admits through the door", async () => {
    const founder = await member("Founder");
    const commitment = randomHex(64);
    const doorKey = key();
    const chain = await createRollingGenesis(
      randomHex(16),
      founder.card,
      founder.signer,
      true,
      foundingDoor(founder.card.identity, commitment, doorKey),
    );
    let view = await verifyRollingChain(chain);
    expect(view.door).toEqual({
      state: "on",
      epoch: 1,
      suite: DOOR_RECORD_SUITE,
      locatorCommitment: commitment,
      doorKey,
      by: founder.card.identity,
    });
    expect(doorHolders(view)).toEqual([founder.card.identity]);
    const guest = await member("Arrival");
    // The add certifies the entrant's consent. Arriving, it holds nothing.
    const added = await addThroughDoor(chain, view, [founder], guest);
    expect(added.arriving).toEqual([guest.card]);
    expect(added.doorEntrants).toEqual([guest.card.identity]);
    expect(doorHolders(added)).toEqual([founder.card.identity]);
    // Seated, it is an eligible holder.
    view = await seat(chain, added, [founder], guest);
    expect(view.members).toEqual([founder.card, guest.card]);
    expect(view.doorEntrants).toEqual([guest.card.identity]);
    expect(doorHolders(view)).toEqual([
      founder.card.identity,
      guest.card.identity,
    ]);
    // The whole chain verifies again from its bytes.
    const copy = JSON.parse(JSON.stringify(chain)) as RollingChain;
    expect((await verifyRollingChain(copy)).doorEntrants).toEqual([
      guest.card.identity,
    ]);
  });

  test("turning the door on, rotating it and off; members validate each record", async () => {
    const { chain, view: start, devices } = await group(3);
    const opener = devices[0];
    const on = await opened(start, opener);
    expect(on.door.epoch).toBe(1);
    let view = await certify(chain, start, devices, on);
    expect(view.door?.state).toBe("on");
    expect(doorHolders(view)).toEqual([opener.card.identity]);
    // Turned on again: new words and a new key, epoch 2.
    await expect(
      opened(view, opener, {
        locatorCommitment: view.door!.locatorCommitment,
      }),
    ).rejects.toThrow();
    const rotated = await opened(view, opener);
    view = await certify(chain, view, devices, rotated);
    expect(view.door?.epoch).toBe(2);
    expect(doorHolders(view)).toEqual([opener.card.identity]);
    const off = await rollingDoor(view, { state: "off" });
    view = await certify(chain, view, devices, off);
    expect(view.door).toEqual({
      state: "off",
      epoch: 3,
      suite: DOOR_RECORD_SUITE,
    });
    expect(doorHolders(view)).toEqual([]);
    await expect(rollingDoor(view, { state: "off" })).rejects.toThrow();
    // A record that skips an epoch, names an unknown suite or holds a key
    // while off is refused.
    // Each carries a state digest, so it is the record that is refused.
    const position = {
      type: "door",
      roomId: view.roomId,
      parent: view.head,
      epoch: view.epoch + 1,
      state: randomHex(64),
    };
    for (const door of [
      { ...off.door, epoch: 5 },
      { state: "off", epoch: 4, suite: DOOR_RECORD_SUITE, doorKey: key() },
      { state: "on", epoch: 4, suite: DOOR_RECORD_SUITE },
    ])
      await expect(
        verifyRollingProposal(view, { ...position, door }),
      ).rejects.toThrow();
    await expect(
      verifyRollingProposal(view, {
        ...position,
        door: { ...on.door, epoch: 4, suite: "p2party/door/v9/other" },
        consent: on.consent,
      }),
    ).rejects.toBeInstanceOf(DoorSuiteUnknown);
  });

  test("an open door needs the consent of the member it names", async () => {
    const { chain, view, devices } = await group(3);
    const [named, other] = [devices[0], devices[1]];
    const door = {
      state: "on" as const,
      locatorCommitment: randomHex(64),
      doorKey: key(),
      by: named.card.identity,
    };
    // Nobody can open the door in another member's name: no consent, or
    // another member's signature, or a forged one.
    await expect(rollingDoor(view, door)).rejects.toThrow();
    await expect(
      signDoorConsent(view, nextDoor(view, door), other.signer),
    ).rejects.toThrow();
    const forged = await other.signer.sign(
      new TextEncoder().encode("not the named member's consent"),
    );
    await expect(rollingDoor(view, door, forged)).rejects.toThrow();
    // A consent from an earlier position is not replayed at a later one.
    const consent = await signDoorConsent(
      view,
      nextDoor(view, door),
      named.signer,
    );
    const first = await rollingDoor(view, door, consent);
    const later = await certify(chain, view, devices, first);
    const off = await rollingDoor(later, { state: "off" });
    const closed = await certify(chain, later, devices, off);
    await expect(
      verifyRollingProposal(closed, {
        type: "door",
        roomId: closed.roomId,
        parent: closed.head,
        epoch: closed.epoch + 1,
        door: { ...first.door, epoch: 3 },
        consent,
        state: randomHex(64),
      }),
    ).rejects.toThrow();
    // Voters refuse it as well.
    await expect(
      devices[2].voter.vote(closed, {
        type: "door",
        roomId: closed.roomId,
        parent: closed.head,
        epoch: closed.epoch + 1,
        door: { ...first.door, epoch: 3 },
        consent,
        state: randomHex(64),
      }),
    ).rejects.toThrow();
    // Properly signed, it passes.
    const again = await opened(closed, named);
    expect((await certify(chain, closed, devices, again)).door?.epoch).toBe(3);
  });

  test("only the coordinator turns the door on, holding it; any member's request closes it", async () => {
    const { chain, view, devices } = await group(3);
    const member = devices[1];
    expect(view.host).toBe(devices[0].card.identity);
    // A member that is not the coordinator cannot open the door, even in its
    // own name and with its own consent: the proposal is refused, and so is
    // a vote on one someone built anyway.
    const fields = {
      state: "on" as const,
      locatorCommitment: randomHex(64),
      doorKey: key(),
      by: member.card.identity,
    };
    const record = nextDoor(view, fields);
    const consent = await signDoorConsent(view, record, member.signer);
    const only = "Only the coordinator turns the door on, and holds it.";
    await expect(rollingDoor(view, fields, consent)).rejects.toThrow(only);
    const built = {
      type: "door",
      roomId: view.roomId,
      parent: view.head,
      epoch: view.epoch + 1,
      door: record,
      consent,
      state: randomHex(64),
    };
    await expect(verifyRollingProposal(view, built)).rejects.toThrow(only);
    await expect(
      devices[2].voter.vote(view, built as RollingProposal),
    ).rejects.toThrow(only);
    // The coordinator opens it; closing needs no holder's consent.
    const open = await certify(
      chain,
      view,
      devices,
      await opened(view, devices[0]),
    );
    const closed = await certify(
      chain,
      open,
      devices,
      await rollingDoor(open, { state: "off" }),
    );
    expect(closed.door?.state).toBe("off");
  });

  test("a PIN entrant holds the door only with its own signed consent", async () => {
    const { chain, view: start, devices, host } = await group(2);
    let view = await certify(chain, start, devices, await opened(start, host));
    const consenting = await member("Holds");
    view = await admitThroughDoor(chain, view, devices, consenting);
    expect(doorHolders(view)).toContain(consenting.card.identity);
    const declining = await member("Declines");
    const voters = [...devices, consenting];
    view = await admitThroughDoor(chain, view, voters, declining, false);
    // Seated like the other, and no holder: it never consented.
    expect(view.members).toContainEqual(declining.card);
    expect(doorHolders(view)).not.toContain(declining.card.identity);
    // A consent the coordinator adds in the entrant's name is refused, and
    // one from an earlier admission is not replayed.
    const third = await member("Third");
    const grant = await authorizeRollingJoin(
      view,
      third.card,
      host.signer,
      view.door!.epoch,
    );
    const p = await proveRollingJoin(view, grant, third.signer);
    if (p.type !== "add") throw Error();
    const stolen = (
      chain.certificates.find(
        (c) =>
          c.proposal.type === "add" &&
          c.proposal.grant.member.identity === consenting.card.identity,
      )!.proposal as { holding?: string }
    ).holding!;
    for (const holding of [
      await host.signer.sign(new TextEncoder().encode("hold")),
      stolen,
    ])
      await expect(
        verifyRollingProposal(view, { ...p, holding }),
      ).rejects.toThrow("signature");
    // Without a door grant there is nothing to consent to.
    const plain = await authorizeRollingJoin(view, third.card, host.signer);
    await expect(
      proveRollingJoin(view, plain, third.signer, true),
    ).rejects.toThrow();
  });

  test("R4.7: with the door off a door grant is refused, and a tampered record breaks the chain", async () => {
    const { chain, view: start, devices, host } = await group(2);
    const guest = await member("Arrival");
    // No door at all.
    await expect(
      authorizeRollingJoin(start, guest.card, host.signer, 1),
    ).rejects.toThrow();
    let view = await certify(chain, start, devices, await opened(start, host));
    // A grant for another door epoch is refused.
    await expect(
      authorizeRollingJoin(view, guest.card, host.signer, 2),
    ).rejects.toThrow();
    const grant = await authorizeRollingJoin(view, guest.card, host.signer, 1);
    view = await certify(
      chain,
      view,
      devices,
      await rollingDoor(view, { state: "off" }),
    );
    // The door closed: a grant signed while it was open gets no vote now.
    const late = await authorizeRollingJoin(view, guest.card, host.signer);
    expect(late.door).toBeUndefined();
    await expect(
      verifyRollingProposal(view, {
        ...(await proveRollingJoin(view, late, guest.signer)),
        grant: { ...late, door: 1 },
      }),
    ).rejects.toThrow();
    await expect(
      devices[1].voter.vote(view, {
        type: "add",
        roomId: view.roomId,
        parent: view.head,
        epoch: view.epoch + 1,
        grant: { ...grant, parent: view.head, epoch: view.epoch + 1 },
        proof: "00",
        state: randomHex(64),
      }),
    ).rejects.toThrow();
    // Tampering with a certified door record breaks the chain.
    const tampered = JSON.parse(JSON.stringify(chain)) as RollingChain;
    const record = tampered.certificates.find(
      (c) => c.proposal.type === "door" && c.proposal.door.state === "on",
    )!.proposal as Extract<RollingProposal, { type: "door" }>;
    (record.door as { doorKey?: string }).doorKey = key();
    await expect(verifyRollingChain(tampered)).rejects.toThrow();
  });
});
