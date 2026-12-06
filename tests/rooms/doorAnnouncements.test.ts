import "./support/environment";
import { newGroupEntry } from "../../src/rooms/groupIntroduction";
import { hostedStores } from "../../src/rooms/hostedBlindChat";
import { linkDoorInstances, linkDoorOrigin } from "../../src/rooms/linkDoor";
import type { DoorInstance } from "../../src/rooms/doorAdmission";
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
  doorHolders,
  nextDoor,
  proveRollingJoin,
  rollingDoor,
  signDoorConsent,
  type RollingView,
} from "../../src/rooms/rollingGroupMembership";
import {
  DoorDirectory,
  DoorOperators,
  PendingHeld,
  readDoorHeld,
  readDoorPass,
  signDoorHeld,
  signDoorPass,
} from "../../src/rooms/doorAnnouncements";

const key = () =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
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
 * consented to hold it. Member 1 is private. `added`: the head at which the
 * entrant was added and had yet to take its seat. */
async function room() {
  const { chain, view: start, devices, host } = await group(3);
  const opened = await certify(chain, start, devices, await open(start, host));
  const entrant = await member("Entrant");
  const grant = await authorizeRollingJoin(
    opened,
    entrant.card,
    host.signer,
    opened.door!.epoch,
  );
  const p = await proveRollingJoin(opened, grant, entrant.signer, true);
  const added = await certify(chain, opened, devices, p);
  expect(doorHolders(added)).toEqual([host.card.identity]);
  const view = await seat(chain, added, devices, entrant);
  const all = [...devices, entrant];
  expect(doorHolders(view)).toEqual([
    host.card.identity,
    entrant.card.identity,
  ]);
  return { chain, view, added, host, private: devices[1], entrant, all };
}
const origin = "https://door.example";
const listed = new Set([origin]);
const directory = [
  {
    origin,
    operator: { key: "ed25519.k", name: "door" },
    roles: {
      signal: { url: "wss://signal.door.example/ws" },
      lookup: { urls: ["stun:stun.door.example:3478"] },
    },
  },
];

describe("door announcements", () => {
  test("announcements kept for later: only from a holder or the coordinator, for a holder, a few", async () => {
    const r = await room();
    const v = r.view;
    const held = (holder: string) => ({
      kind: "door-held" as const,
      holder,
      epoch: v.door!.epoch,
      origin,
      at: Date.now(),
      signature: "x",
    });
    const pending = new PendingHeld<string>(2);
    const host = r.host.card.identity,
      entrant = r.entrant.card.identity,
      other = r.private.card.identity;
    // Not a holder; a holder's frame from a member that is neither it nor
    // the coordinator.
    expect(pending.keep(v, "e", other, held(other))).toBe(false);
    expect(pending.keep(v, "e", other, held(entrant))).toBe(false);
    expect(pending.size).toBe(0);
    // From the holder itself, and from the coordinator: one per holder.
    expect(pending.keep(v, "e", entrant, held(entrant))).toBe(true);
    expect(pending.keep(v, "e", host, held(entrant))).toBe(true);
    expect(pending.keep(v, "e", host, held(host))).toBe(true);
    expect(pending.size).toBe(2);
    // Over the cap the oldest goes.
    const capped = new PendingHeld<string>(1);
    capped.keep(v, "e", entrant, held(entrant));
    capped.keep(v, "e", host, held(host));
    expect(capped.take().map(({ f }) => f.holder)).toEqual([host]);
    expect(capped.size).toBe(0);
  });

  test("door-held counts only from an eligible holder of this epoch", async () => {
    const r = await room();
    const genuine = await signDoorHeld(r.view, r.entrant.signer, origin);
    expect(await readDoorHeld(r.view, genuine, listed)).toMatchObject({
      holder: r.entrant.card.identity,
      origin,
    });
    // A private member is never a holder, whatever it signs.
    expect(
      await readDoorHeld(
        r.view,
        await signDoorHeld(r.view, r.private.signer, origin),
        listed,
      ),
    ).toBeUndefined();
    // Nor is the entrant before it took its seat, consent or not.
    expect(
      await readDoorHeld(
        r.added,
        await signDoorHeld(r.added, r.entrant.signer, origin),
        listed,
      ),
    ).toBeUndefined();
    // Someone else's signature, or an altered origin, is refused.
    expect(
      await readDoorHeld(
        r.view,
        { ...genuine, origin: "https://other.test" },
        new Set([origin, "https://other.test"]),
      ),
    ).toBeUndefined();
    expect(
      await readDoorHeld(
        r.view,
        {
          ...genuine,
          holder: r.host.card.identity,
        },
        listed,
      ),
    ).toBeUndefined();
    // From the future it is refused; its time never passes the clock.
    const future = await signDoorHeld(
      r.view,
      r.entrant.signer,
      origin,
      Date.now() + 3_600_000,
    );
    expect(await readDoorHeld(r.view, future, listed)).toBeUndefined();
    // After the door turns on again with new words, the old epoch is stale.
    const rotated = await certify(
      r.chain,
      r.view,
      r.all,
      await open(r.view, r.host),
    );
    expect(await readDoorHeld(rotated, genuine, listed)).toBeUndefined();
  });

  test("finding 11: an origin the signed directory does not list is ignored", async () => {
    const r = await room();
    // Signed by an eligible holder, but at an origin no directory entry
    // names: ignored, so it neither moves R1 nor empties the room's lookups.
    const unlisted = await signDoorHeld(
      r.view,
      r.entrant.signer,
      "https://unlisted.test",
    );
    expect(await readDoorHeld(r.view, unlisted, listed)).toBeUndefined();
    // "Stopped" (an empty origin) needs no directory entry.
    const stopped = await signDoorHeld(r.view, r.entrant.signer, "");
    expect(await readDoorHeld(r.view, stopped, listed)).toMatchObject({
      origin: "",
    });
  });

  test("hosts kept out of ICE come from the signed directory, not the announcement", async () => {
    const r = await room();
    const announced = {
      ...(await signDoorHeld(r.view, r.entrant.signer, origin)),
      hosts: ["stun.victim.example", "10.0.0.1"],
    };
    const held = await readDoorHeld(r.view, announced, listed);
    expect(held).toBeDefined();
    expect(held).not.toHaveProperty("hosts");
    const ops = new DoorOperators();
    ops.servedAt(held!.origin, directory);
    expect(ops.checkpoint().served).toEqual([
      [origin, ["door.example", "signal.door.example", "stun.door.example"]],
    ]);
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
    // To the entrant before it took its seat.
    const early = await signDoorPass(r.added, r.host.signer, to);
    expect(await readDoorPass(r.added, early, seen)).toBeUndefined();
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

  describe("R1: operators that served this room's door", () => {
    const lookup = ["stun:stun.door.example:3478", "stun:stun.other.example"];
    const second = {
      origin: "https://door-b.example",
      operator: { key: "ed25519.b", name: "door b" },
      roles: {
        signal: { url: "wss://signal.door-b.example/ws" },
        lookup: { urls: ["stun:stun.door-b.example"] },
      },
    };
    const both = [...directory, second];
    const urls = [...lookup, "stun:stun.door-b.example"];

    test("a private member sends no STUN while an origin waits for the directory", () => {
      const ops = new DoorOperators();
      expect(ops.lookup(lookup)).toEqual(lookup);
      // Named before the directory loaded: nothing can be shown not to be
      // the operator's, so no lookup server at all.
      ops.servedAt(origin);
      expect(ops.unverified).toBe(true);
      expect(ops.lookup(lookup)).toEqual([]);
      // Verified: only the door operator's hosts are left out.
      ops.verify(directory);
      expect(ops.lookup(lookup)).toEqual(["stun:stun.other.example"]);
    });

    test("an origin the directory does not list changes nothing", () => {
      const ops = new DoorOperators();
      // From an invitation or an announcement, checked against the directory.
      expect(ops.servedAt("https://unlisted.test", directory)).toBe(false);
      expect(ops.lookup(lookup)).toEqual(lookup);
      // Pending before the directory came, then dropped by it.
      ops.servedAt("https://unlisted.test");
      expect(ops.lookup(lookup)).toEqual([]);
      ops.verify(directory);
      expect(ops.unverified).toBe(false);
      expect(ops.excluded().size).toBe(0);
      expect(ops.lookup(lookup)).toEqual(lookup);
    });

    test("an operator that leaves the directory stays filtered, across a reload", () => {
      const ops = new DoorOperators();
      ops.servedAt(origin, directory);
      // The directory no longer lists it; its hosts were kept when verified.
      ops.verify([second]);
      expect(ops.lookup(lookup)).toEqual(["stun:stun.other.example"]);
      const restored = new DoorOperators(
        JSON.parse(JSON.stringify(ops.checkpoint())),
      );
      expect(restored.lookup(lookup)).toEqual(["stun:stun.other.example"]);
      restored.verify([second]);
      expect(restored.lookup(lookup)).toEqual(["stun:stun.other.example"]);
    });

    test("a damaged saved set fails closed: no STUN to an operator that served the door", () => {
      const doorStun = "stun:stun.door.example:3478";
      const saved = new DoorOperators();
      saved.servedAt(origin, both);
      saved.servedAt(second.origin, both);
      const good = saved.checkpoint();
      const damaged = {
        // A bare origin, as an older build wrote it.
        plain: { ...good, served: [origin, good.served[1]] },
        // A tuple without hosts, or with a host that is not a string.
        malformed: { ...good, served: [[origin], good.served[1]] },
        badHost: { ...good, served: [[origin, [7]], good.served[1]] },
        // Cut short: one entry fewer than the count it was saved with.
        truncated: { ...good, served: [good.served[1]] },
      };
      for (const [name, state] of Object.entries(damaged)) {
        const ops = new DoorOperators(JSON.parse(JSON.stringify(state)));
        // Until the directory is here, no lookup server at all.
        expect([name, ops.lookup(urls)]).toEqual([name, []]);
        // Then the operator stays out, whatever was lost.
        ops.verify(both);
        expect([name, ops.lookup(urls).includes(doorStun)]).toEqual([
          name,
          false,
        ]);
        expect(ops.lookup(urls)).toContain("stun:stun.other.example");
      }
    });

    test("after the door turns off or moves to another operator, both stay excluded, and a reload keeps them", () => {
      const ops = new DoorOperators();
      ops.servedAt(origin, both);
      expect(ops.lookup(urls)).toEqual([
        "stun:stun.other.example",
        "stun:stun.door-b.example",
      ]);
      ops.servedAt(second.origin, both);
      expect(ops.lookup(urls)).toEqual(["stun:stun.other.example"]);
      const restored = new DoorOperators(
        JSON.parse(JSON.stringify(ops.checkpoint())),
      );
      expect(restored.lookup(urls)).toEqual(["stun:stun.other.example"]);
    });

    test("a member that entered through an operator still uses it, and only it", () => {
      const ops = new DoorOperators();
      ops.contactedAt(origin);
      ops.servedAt(origin, both);
      expect(ops.lookup(urls)).toEqual(urls);
      ops.servedAt(second.origin, both);
      expect(ops.lookup(urls)).toEqual(lookup);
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

  describe("D26: who reached the link's operator keeps its lookup servers", () => {
    const [stores] = hostedStores();
    const operator = { key: "ed25519.p2party", name: "p2party" };
    const other: DoorInstance = {
      origin: "https://other.example",
      operator: { key: "ed25519.other", name: "other" },
      roles: { lookup: { urls: ["stun:stun.other.example"] } },
    };
    const shapes: Record<string, DoorInstance[]> = {
      // One operator lists its stores, signaling and lookup at one origin.
      production: [
        {
          origin: stores,
          operator,
          roles: {
            signal: { url: "wss://signal.p2party.example/ws" },
            lookup: { urls: ["stun:stun.p2party.example:3478"] },
          },
        },
        other,
      ],
      // The same operator, one origin for each role.
      split: [
        { origin: stores, operator, roles: {} },
        {
          origin: "https://signal.p2party.example",
          operator,
          roles: { signal: { url: "wss://signal.p2party.example/ws" } },
        },
        {
          origin: "https://stun.p2party.example",
          operator,
          roles: { lookup: { urls: ["stun:stun.p2party.example:3478"] } },
        },
        other,
      ],
    };
    const urls = ["stun:stun.p2party.example:3478", "stun:stun.other.example"];
    const entry = newGroupEntry("a".repeat(32), "b".repeat(64), true);
    /** What every member that knows the room's link does (syncLinkDoor). */
    const knowsLink = (directory: DoorInstance[]) => {
      const ops = new DoorOperators();
      ops.servedAt(linkDoorOrigin(entry)!, directory);
      for (const instance of linkDoorInstances(entry, directory))
        ops.servedAt(instance.origin, directory);
      return ops;
    };
    for (const [shape, directory] of Object.entries(shapes))
      test(shape + " directory", () => {
        expect(linkDoorOrigin(entry)).toBe(stores);
        expect(linkDoorInstances(entry, directory)).toHaveLength(1);
        // A member that came through a member, or back through the
        // members: it never reached the operator, and keeps it out.
        const forwarded = knowsLink(directory);
        expect(forwarded.lookup(urls)).toEqual(["stun:stun.other.example"]);
        // The coordinator serving the link, and a guest whose introduction
        // ran through the stores (groupIntroduction.ts, meetGroup).
        const viaStores = knowsLink(directory);
        viaStores.contactedAt(stores, directory);
        expect(viaStores.lookup(urls)).toEqual(urls);
        // A guest the link's door admitted (roomEntry.ts, joinByLink).
        const viaDoor = knowsLink(directory);
        for (const instance of linkDoorInstances(entry, directory))
          viaDoor.contactedAt(instance.origin, directory);
        expect(viaDoor.lookup(urls)).toEqual(urls);
        // Reached before the directory came: counted once it does, also
        // across a reload.
        const early = new DoorOperators();
        early.servedAt(stores);
        early.contactedAt(stores);
        expect(early.lookup(urls)).toEqual([]);
        early.verify(directory);
        expect(early.lookup(urls)).toEqual(urls);
        const restored = new DoorOperators(
          JSON.parse(JSON.stringify(early.checkpoint())),
        );
        expect(restored.lookup(urls)).toEqual(urls);
      });
  });

  describe("the directory entries of the operators this browser contacted", () => {
    // As production lists one operator: its signaling at one origin, its
    // lookup and relay at another, under one key; another operator beside.
    const key = "ed25519.door";
    const signaling: DoorInstance = {
      origin: "https://signaling.door.example",
      operator: { key, name: "door" },
      roles: { signal: { url: "wss://signaling.door.example/ws" } },
    };
    const validator: DoorInstance = {
      origin: "https://validator.door.example",
      operator: { key, name: "door" },
      roles: {
        lookup: { urls: ["stun:stun.door.example:3478"] },
        relay: {
          url: "https://validator.door.example/service/relay-grant",
          urls: ["turn:turn.door.example:3478?transport=udp"],
          addresses: ["192.0.2.1"],
          bytesPerSecond: 32_000,
          grantSeconds: 900,
          grants: ["account"],
        },
      },
    };
    const other: DoorInstance = {
      origin: "https://other.example",
      operator: { key: "ed25519.other", name: "other" },
      roles: {
        signal: { url: "wss://other.example/ws" },
        lookup: { urls: ["stun:stun.other.example"] },
      },
    };
    const listed = [signaling, validator, other];
    const doorStun = "stun:stun.door.example:3478";
    const otherStun = "stun:stun.other.example";

    test("after contact: every entry under that operator's key", () => {
      // A guest that knocked, counted before the directory came: it waits.
      const early = new DoorOperators();
      early.contactedAt(signaling.origin);
      expect(early.contactedEntries()).toBeUndefined();
      expect(early.contactedEntries(listed)).toEqual([signaling, validator]);
      // A holder, counted with the directory.
      const holder = new DoorOperators();
      holder.contactedAt(signaling.origin, listed);
      holder.servedAt(signaling.origin, listed);
      expect(holder.contactedEntries(listed)).toEqual([signaling, validator]);
      // R1 lets that operator's lookup through: this browser contacted it.
      expect(holder.lookup([doorStun])).toEqual([doorStun]);
      // And across a reload.
      const restored = new DoorOperators(
        JSON.parse(JSON.stringify(holder.checkpoint())),
      );
      expect(restored.contactedEntries(listed)).toEqual([signaling, validator]);
    });

    test("before contact: none", () => {
      const ops = new DoorOperators();
      expect(ops.contactedEntries()).toEqual([]);
      expect(ops.contactedEntries(listed)).toEqual([]);
      // The operator served the door; this browser never reached it.
      ops.servedAt(signaling.origin, listed);
      expect(ops.contactedEntries(listed)).toEqual([]);
    });

    test("a served operator this browser did not contact stays out", () => {
      const ops = new DoorOperators();
      ops.servedAt(signaling.origin, listed);
      // This browser entered through the other operator.
      ops.contactedAt(other.origin, listed);
      expect(ops.contactedEntries(listed)).toEqual([other]);
      expect(ops.lookup([doorStun, otherStun])).toEqual([otherStun]);
    });

    test("contact with one operator names no other operator's entries", () => {
      const ops = new DoorOperators();
      ops.contactedAt(signaling.origin, listed);
      expect(ops.contactedEntries(listed)).toEqual([signaling, validator]);
      // An origin the directory does not list names no operator at all.
      const unlisted = new DoorOperators();
      unlisted.contactedAt("https://unlisted.example", listed);
      expect(unlisted.contactedEntries(listed)).toEqual([]);
    });
  });
});
