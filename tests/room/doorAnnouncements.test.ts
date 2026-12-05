import "./support/environment";
import { describe, expect, test } from "bun:test";
import { group, member, randomHex, type Device } from "./support/rollingGroup";
import {
  applyRollingCertificate,
  authorizeRollingJoin,
  certifyRollingChange,
  doorHolders,
  nextDoor,
  proveRollingJoin,
  rollingDoor,
  signDoorConsent,
  type RollingChain,
  type RollingProposal,
  type RollingView,
} from "../../src/room/rollingGroupMembership";
import {
  DoorDirectory,
  doorOperatorHosts,
  r1LookupUrls,
  readDoorHeld,
  readDoorPass,
  signDoorHeld,
  signDoorPass,
} from "../../src/room/doorAnnouncements";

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
async function open(view: RollingView, opener: Device) {
  const fields = {
    state: "on" as const,
    locatorCommitment: randomHex(64),
    doorKey: key(),
    by: opener.card.identity,
  };
  return rollingDoor(
    view,
    fields,
    await signDoorConsent(view, nextDoor(view, fields), opener.signer),
  );
}
/** A room of three with the door on by member 0, and a PIN entrant that
 * consented to hold it. Member 1 is private. */
async function room() {
  const { chain, view: start, devices, host } = await group(3);
  let view = await certify(chain, start, devices, await open(start, host));
  const entrant = await member("Entrant");
  const grant = await authorizeRollingJoin(
    view,
    entrant.card,
    host.signer,
    view.door!.epoch,
  );
  const p = await proveRollingJoin(view, grant, entrant.signer, true);
  view = await certify(chain, view, devices, p);
  const all = [...devices, entrant];
  expect(doorHolders(view)).toEqual([
    host.card.identity,
    entrant.card.identity,
  ]);
  return { chain, view, host, private: devices[1], entrant, all };
}
const origin = "https://door.example";
const directory = [
  {
    origin,
    operator: { key: "ed25519.k" },
    roles: {
      signal: { url: "wss://signal.door.example/ws" },
      lookup: { urls: ["stun:stun.door.example:3478"] },
    },
  },
];

describe("door announcements", () => {
  test("door-held counts only from an eligible holder of this epoch", async () => {
    const r = await room();
    const genuine = await signDoorHeld(r.view, r.entrant.signer, origin);
    expect(await readDoorHeld(r.view, genuine)).toMatchObject({
      holder: r.entrant.card.identity,
      origin,
    });
    // A private member is never a holder, whatever it signs.
    expect(
      await readDoorHeld(
        r.view,
        await signDoorHeld(r.view, r.private.signer, origin),
      ),
    ).toBeUndefined();
    // Someone else's signature, or an altered origin, is refused.
    expect(
      await readDoorHeld(r.view, { ...genuine, origin: "https://other.test" }),
    ).toBeUndefined();
    expect(
      await readDoorHeld(r.view, {
        ...genuine,
        holder: r.host.card.identity,
      }),
    ).toBeUndefined();
    // From the future it is refused; its time never passes the clock.
    const future = await signDoorHeld(
      r.view,
      r.entrant.signer,
      origin,
      Date.now() + 3_600_000,
    );
    expect(await readDoorHeld(r.view, future)).toBeUndefined();
    // After the door turns on again with new words, the old epoch is stale.
    const rotated = await certify(
      r.chain,
      r.view,
      r.all,
      await open(r.view, r.host),
    );
    expect(await readDoorHeld(rotated, genuine)).toBeUndefined();
  });

  test("hosts kept out of ICE come from the signed directory, not the announcement", async () => {
    const r = await room();
    const announced = {
      ...(await signDoorHeld(r.view, r.entrant.signer, origin)),
      hosts: ["stun.victim.example", "10.0.0.1"],
    };
    const held = await readDoorHeld(r.view, announced);
    expect(held).toBeDefined();
    expect(held).not.toHaveProperty("hosts");
    expect([...doorOperatorHosts([held!.origin], directory)].sort()).toEqual([
      "door.example",
      "signal.door.example",
      "stun.door.example",
    ]);
    // An origin the directory does not list blocks nothing.
    expect(doorOperatorHosts(["https://unknown.test"], directory).size).toBe(0);
  });

  test("a door-pass forged or replayed through the coordinator is rejected", async () => {
    const r = await room();
    const seen = new Set<string>();
    const to = r.entrant.card.identity;
    // Forged: signed by the private member, or by someone in the holder's name.
    const forged = await signDoorPass(r.view, r.private.signer, to);
    expect(await readDoorPass(r.view, forged, seen)).toBeUndefined();
    const impersonated = {
      ...(await signDoorPass(r.view, r.private.signer, to)),
      holder: r.host.card.identity,
    };
    expect(await readDoorPass(r.view, impersonated, seen)).toBeUndefined();
    // To a member that never consented to hold the door.
    const toPrivate = await signDoorPass(
      r.view,
      r.host.signer,
      r.private.card.identity,
    );
    expect(await readDoorPass(r.view, toPrivate, seen)).toBeUndefined();
    // Stale.
    const old = await signDoorPass(
      r.view,
      r.host.signer,
      to,
      Date.now() - 120_000,
    );
    expect(await readDoorPass(r.view, old, seen)).toBeUndefined();
    // Genuine: accepted once, and its replay does nothing.
    const genuine = await signDoorPass(r.view, r.host.signer, to);
    expect(await readDoorPass(r.view, genuine, seen)).toEqual({
      holder: r.host.card.identity,
      to,
      epoch: r.view.door!.epoch,
    });
    expect(await readDoorPass(r.view, genuine, seen)).toBeUndefined();
  });

  describe("R1 lookup while the door is on", () => {
    const lookup = ["stun:stun.door.example:3478", "stun:stun.other.example"];
    const holders = new Set([origin]);
    const base = { contacted: false, doorOn: true, holderOrigins: holders };

    test("a private member sends no STUN to the door's operator while the directory loads, or after it failed", () => {
      // Pending or failed: nothing can be shown not to be the operator's.
      expect(r1LookupUrls(lookup, { ...base, directory: undefined })).toEqual(
        [],
      );
      // Verified: only the door operator's hosts are left out.
      expect(r1LookupUrls(lookup, { ...base, directory })).toEqual([
        "stun:stun.other.example",
      ]);
      // An announced origin the directory does not list stays closed.
      expect(
        r1LookupUrls(lookup, {
          ...base,
          holderOrigins: new Set([origin, "https://unlisted.test"]),
          directory,
        }),
      ).toEqual([]);
    });

    test("a member that entered through the operator, or a room without a door holder, is unaffected", () => {
      expect(
        r1LookupUrls(lookup, {
          ...base,
          contacted: true,
          directory: undefined,
        }),
      ).toEqual(lookup);
      expect(
        r1LookupUrls(lookup, {
          ...base,
          holderOrigins: new Set(),
          directory: undefined,
        }),
      ).toEqual(lookup);
      expect(
        r1LookupUrls(lookup, { ...base, doorOn: false, directory: undefined }),
      ).toEqual(lookup);
    });

    test("a failed or empty load is retried with backoff and never kept", async () => {
      let now = 0;
      const answers: (readonly (typeof directory)[number][] | Error)[] = [
        new Error("down"),
        [],
        directory,
      ];
      let loads = 0,
        notified = 0;
      const loader = new DoorDirectory(
        async () => {
          const next = answers[loads++];
          if (next instanceof Error) throw next;
          return next;
        },
        () => notified++,
        () => now,
      );
      loader.ensure();
      await Bun.sleep(5);
      expect(loads).toBe(1);
      expect(loader.value).toBeUndefined();
      // Within the backoff nothing more is fetched.
      loader.ensure();
      await Bun.sleep(5);
      expect(loads).toBe(1);
      now += 1000;
      await Bun.sleep(1020);
      // The empty answer is not kept either.
      expect(loads).toBe(2);
      expect(loader.value).toBeUndefined();
      now += 2000;
      await Bun.sleep(2020);
      expect(loads).toBe(3);
      expect(loader.value).toEqual(directory);
      expect(notified).toBe(1);
      loader.close();
    });
  });
});
