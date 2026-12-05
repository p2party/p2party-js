import "./support/environment";
import { describe, expect, test } from "bun:test";
import { group, member, randomHex, type Device } from "./support/rollingGroup";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  createRollingGenesis,
  doorHolders,
  DOOR_RECORD_SUITE,
  DoorSuiteUnknown,
  foundingDoor,
  proveRollingJoin,
  rollingDoor,
  verifyDoorAdmission,
  verifyRollingChain,
  verifyRollingProposal,
  type RollingChain,
  type RollingProposal,
  type RollingView,
} from "../../src/room/rollingGroupMembership";

const key = () =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");

async function certify(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  p: RollingProposal,
) {
  const voters = devices.filter((d) =>
    view.members.some((m) => m.identity === d.card.identity),
  );
  const votes = await Promise.all(voters.map((d) => d.voter.vote(view, p)));
  const cert = await certifyRollingChange(view, p, votes);
  chain.certificates.push(cert);
  return applyRollingCertificate(view, cert);
}

async function admitThroughDoor(
  chain: RollingChain,
  view: RollingView,
  devices: Device[],
  guest: Device,
  door = view.door?.epoch,
) {
  const host = devices.find((d) => d.card.identity === view.host)!;
  const grant = await authorizeRollingJoin(view, guest.card, host.signer, door);
  const p = await proveRollingJoin(view, grant, guest.signer);
  return certify(chain, view, devices, p);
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
    view = await admitThroughDoor(chain, view, [founder], guest);
    expect(view.doorEntrants).toEqual([guest.card.identity]);
    expect(doorHolders(view)).toEqual([
      founder.card.identity,
      guest.card.identity,
    ]);
    // The arrival's own check of its admission.
    await verifyDoorAdmission(chain, guest.card, commitment, doorKey);
    await expect(
      verifyDoorAdmission(chain, guest.card, randomHex(64), doorKey),
    ).rejects.toThrow();
    await expect(
      verifyDoorAdmission(chain, guest.card, commitment, key()),
    ).rejects.toThrow();
    // The whole chain verifies again from its bytes.
    const copy = JSON.parse(JSON.stringify(chain)) as RollingChain;
    expect((await verifyRollingChain(copy)).doorEntrants).toEqual([
      guest.card.identity,
    ]);
  });

  test("turning the door on, rotating it and off; members validate each record", async () => {
    const { chain, view: start, devices } = await group(3);
    const opener = devices[1];
    const on = rollingDoor(start, {
      state: "on",
      locatorCommitment: randomHex(64),
      doorKey: key(),
      by: opener.card.identity,
    });
    expect(on.door.epoch).toBe(1);
    let view = await certify(chain, start, devices, on);
    expect(view.door?.state).toBe("on");
    expect(doorHolders(view)).toEqual([opener.card.identity]);
    // Turned on again: new words and a new key, epoch 2.
    expect(() =>
      rollingDoor(view, {
        state: "on",
        locatorCommitment: view.door!.locatorCommitment,
        doorKey: key(),
        by: opener.card.identity,
      }),
    ).toThrow();
    const rotated = rollingDoor(view, {
      state: "on",
      locatorCommitment: randomHex(64),
      doorKey: key(),
      by: devices[2].card.identity,
    });
    view = await certify(chain, view, devices, rotated);
    expect(view.door?.epoch).toBe(2);
    expect(doorHolders(view)).toEqual([devices[2].card.identity]);
    const off = rollingDoor(view, { state: "off" });
    view = await certify(chain, view, devices, off);
    expect(view.door).toEqual({
      state: "off",
      epoch: 3,
      suite: DOOR_RECORD_SUITE,
    });
    expect(doorHolders(view)).toEqual([]);
    expect(() => rollingDoor(view, { state: "off" })).toThrow();
    // A record that skips an epoch, names an unknown suite or holds a key
    // while off is refused.
    for (const door of [
      { ...off.door, epoch: 5 },
      { ...on.door, epoch: 4, suite: "p2party/door/v9/other" },
      { state: "off", epoch: 4, suite: DOOR_RECORD_SUITE, doorKey: key() },
      { state: "on", epoch: 4, suite: DOOR_RECORD_SUITE },
    ])
      await expect(
        verifyRollingProposal(view, {
          type: "door",
          roomId: view.roomId,
          parent: view.head,
          epoch: view.epoch + 1,
          door,
        }),
      ).rejects.toThrow();
    await expect(
      verifyRollingProposal(view, {
        type: "door",
        roomId: view.roomId,
        parent: view.head,
        epoch: view.epoch + 1,
        door: { ...on.door, epoch: 4, suite: "p2party/door/v9/other" },
      }),
    ).rejects.toBeInstanceOf(DoorSuiteUnknown);
  });

  test("R4.7: with the door off a door grant is refused, and a tampered record breaks the chain", async () => {
    const { chain, view: start, devices, host } = await group(2);
    const guest = await member("Arrival");
    // No door at all.
    await expect(
      authorizeRollingJoin(start, guest.card, host.signer, 1),
    ).rejects.toThrow();
    const on = rollingDoor(start, {
      state: "on",
      locatorCommitment: randomHex(64),
      doorKey: key(),
      by: host.card.identity,
    });
    let view = await certify(chain, start, devices, on);
    // A grant for another door epoch is refused.
    await expect(
      authorizeRollingJoin(view, guest.card, host.signer, 2),
    ).rejects.toThrow();
    const grant = await authorizeRollingJoin(view, guest.card, host.signer, 1);
    view = await certify(
      chain,
      view,
      devices,
      rollingDoor(view, { state: "off" }),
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
      }),
    ).rejects.toThrow();
    // Tampering with a certified door record breaks the chain.
    const tampered = JSON.parse(JSON.stringify(chain)) as RollingChain;
    const record = tampered.certificates.find(
      (c) => c.proposal.type === "door",
    )!.proposal as Extract<RollingProposal, { type: "door" }>;
    (record.door as { doorKey?: string }).doorKey = key();
    await expect(verifyRollingChain(tampered)).rejects.toThrow();
  });
});
