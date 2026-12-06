/**
 * The PIN door against a real signaling server speaking protocol 8
 * (p2party-server, branch feat/signaling-v8-door). Skipped unless the
 * servers are running:
 *
 *   P2PARTY_DOOR_SIGNAL   ws URL of a one-worker server
 *   P2PARTY_DOOR_WORKERS  three ws URLs of one three-worker service, one per
 *                         worker port (SIGNALING_PORT_PER_WORKER=true)
 *   P2PARTY_DOOR_SECOND   ws URL of a second operator's server
 *
 * Each server runs with TRUST_LOCAL_PROXY=true so every socket here can come
 * from its own X-Real-IP, as distinct people do. The room is in memory (no
 * WebRTC in Bun); its member list is real: genesis with the door on, a
 * certified admission through the door, the arrival's own check of it.
 */
import "../rooms/support/environment";
import { wasmBinary } from "../rooms/support/environment";
import { afterAll, describe, expect, test } from "bun:test";
import * as sdk from "../../src/entries/session";
import { doorHolders } from "../../src/rooms/rollingGroupMembership";
import type { DoorInstance } from "../../src/rooms/doorAdmission";
import { DoorAbsent } from "../../src/rooms/connectionProblems";
import { DoorKeeper, doorRank } from "../../src/rooms/doorKeeper";
import {
  DoorKnockEnded,
  DoorSignaling,
  exportDoorKey,
  importDoorKey,
  newDoorSigningKey,
  BASE64URL,
} from "../../src/rooms/doorSignaling";
import { openDoorSession } from "../../src/rooms/doorSession";
import { Room as MemoryRoom } from "../rooms/support/doorRoom";

const SIGNAL = process.env.P2PARTY_DOOR_SIGNAL;
const WORKERS = process.env.P2PARTY_DOOR_WORKERS?.split(",");
const SECOND = process.env.P2PARTY_DOOR_SECOND;

let address = Math.floor(Math.random() * 200) + 20;
const nextIp = () => {
  address++;
  return `10.${String(address % 250)}.${String(Math.floor(address / 250) % 250)}.7`;
};
const sockets: DoorSignaling[] = [];
/** A door socket from its own source address. */
async function connect(url: string, authority?: string) {
  const ip = nextIp();
  const socket = await DoorSignaling.connect(url, {
    webSocket: (u) =>
      new WebSocket(u, {
        headers: { "x-real-ip": ip, "x-forwarded-for": ip },
      } as unknown as string[]),
    ...(authority && { authority }),
  });
  sockets.push(socket);
  return socket;
}
const instance = (
  url: string,
  origin: string,
  key = "ed25519.test",
): DoorInstance => ({
  origin,
  operator: { key, name: "door" },
  roles: { signal: { url } },
});
/** The in-memory room, with door sockets from distinct source addresses. */
class Room extends MemoryRoom {
  static async create() {
    const room = Object.setPrototypeOf(
      await MemoryRoom.create(),
      Room.prototype,
    ) as Room;
    room.connect = connect;
    return room;
  }
}

const until = async (check: () => boolean, ms = 15_000) => {
  const deadline = Date.now() + ms;
  while (!check()) {
    if (Date.now() > deadline) throw Error("timed out");
    await Bun.sleep(25);
  }
};

afterAll(() => {
  for (const socket of sockets) socket.disconnect();
});

describe.skipIf(!SIGNAL)("the PIN door on signaling protocol 8", () => {
  const origin = "https://door-a.test";
  const one = () => [instance(SIGNAL!, origin)];

  test("two clients meet through the door, and the arrival closes its socket", async () => {
    const room = await Room.create();
    const keeper = room.keeper(room.founder.card.identity, one());
    await keeper.evaluate();
    await until(() => !!keeper.held);
    expect(keeper.held?.origin).toBe(origin);
    const arrival = await room.arrival("Arrival");
    const started = performance.now();
    const entry = await room.enter(arrival, one());
    const ms = performance.now() - started;
    expect(entry.origin).toBe(origin);
    expect(room.view.members.map((m) => m.identity)).toContain(
      arrival.guest.card.identity,
    );
    // It consented, so it may hold the door now.
    expect(doorHolders(room.view)).toContain(arrival.guest.card.identity);
    expect(room.view.doorEntrants).toEqual([arrival.guest.card.identity]);
    // The arrival's socket is closed once it is admitted.
    expect(sockets.filter((s) => s.isOpen)).toHaveLength(1);
    console.info(`door admission: ${ms.toFixed(0)} ms`);
    keeper.close();
  }, 60_000);

  test("a wrong PIN finds no door, and a guess at a known locator is refused", async () => {
    const room = await Room.create();
    const keeper = room.keeper(room.founder.card.identity, one());
    await keeper.evaluate();
    await until(() => !!keeper.held);
    const arrival = await room.arrival("Wrong");
    const words = room.words.words.split(" ");
    const wrong = [
      ...words.slice(0, 3),
      words[3] === "abandon" ? "ability" : "abandon",
    ].join(" ");
    await expect(room.enter(arrival, one(), wrong)).rejects.toBeInstanceOf(
      DoorAbsent,
    );
    // Someone that learned the locator but guesses the PIN is refused.
    const socket = await connect(SIGNAL!);
    const knock = socket.knock(room.words.locator);
    await expect(
      openDoorSession(knock, {
        sdk,
        wasmBinary,
        origin,
        pin: crypto.getRandomValues(new Uint8Array(32)),
        signalingKey: socket.loginKey,
      }).then((channel) => channel.receive()),
    ).rejects.toThrow();
    const end = await knock.ended;
    expect(end).toBeInstanceOf(DoorKnockEnded);
    expect(["refused", "gone"]).toContain(end.reason);
    keeper.close();
  }, 60_000);

  test("holder handoff: graceful pass, then the socket lost within the grace", async () => {
    const room = await Room.create();
    const founder = room.founder.card.identity;
    // A PIN entrant that consented to hold the door, with the door key.
    const first = await room.arrival("Entrant");
    const opener = room.keeper(founder, one());
    await opener.evaluate();
    await until(() => !!opener.held);
    await room.enter(first, one());
    opener.close();
    const entrant = first.guest.card.identity;
    const theirKey = await importDoorKey(
      room.doorKey.publicKey.toBase64(BASE64URL),
      await exportDoorKey(room.doorKey),
    );
    const epoch = room.view.door!.epoch;
    const [best, worse] = (
      await Promise.all(
        [founder, entrant].map(async (id) => ({
          id,
          rank: await doorRank(room.view.anchor, epoch, id),
        })),
      )
    )
      .sort((a, b) => (a.rank < b.rank ? -1 : 1))
      .map((r) => r.id);
    const online = new Set([worse]);
    const keepers = new Map<string, DoorKeeper>();
    for (const id of [founder, entrant])
      keepers.set(
        id,
        room.keeper(id, one(), {
          reachable: (x) => online.has(x),
          pass: (to, e) => keepers.get(to)?.takeOver(e),
          secrets: () => ({ ...room.secrets(), doorKey: theirKey }),
        }),
      );
    // Only the worse-ranked member is online: it holds the door.
    await keepers.get(worse)!.evaluate();
    await until(() => !!keepers.get(worse)!.held);
    // Graceful: the first-ranked member comes online; the holder passes the
    // door and the new holder takes it with replace.
    online.add(best);
    const passed = performance.now();
    await keepers.get(worse)!.evaluate();
    await until(() => !!keepers.get(best)!.held && !keepers.get(worse)!.held);
    const graceful = performance.now() - passed;
    expect(graceful).toBeLessThan(2000);
    // Socket lost: the holder's tab dies. Its key keeps the door for 120 s,
    // and only the certified key reopens it in that grace.
    online.delete(best);
    keepers.get(best)!.close();
    const lost = performance.now();
    await keepers.get(worse)!.evaluate();
    await until(() => !!keepers.get(worse)!.held, 15_000);
    const reopened = performance.now() - lost;
    // An arrival is admitted through the new holder.
    const late = await room.arrival("Late");
    await room.enter(late, one());
    expect(room.view.members.map((m) => m.identity)).toContain(
      late.guest.card.identity,
    );
    console.info(
      `door handoff: graceful ${graceful.toFixed(0)} ms, after a lost socket ${reopened.toFixed(0)} ms`,
    );
    for (const k of keepers.values()) k.close();
  }, 90_000);

  test("a door held under another key is a squatter: the member stands aside", async () => {
    const room = await Room.create();
    const squatter = await connect(SIGNAL!);
    expect(
      (await squatter.open(room.words.locator, await newDoorSigningKey())).kind,
    ).toBe("opened");
    const notices: string[] = [];
    const keeper = room.keeper(room.founder.card.identity, one(), {
      notices,
    });
    await keeper.evaluate();
    expect(keeper.held).toBeUndefined();
    expect(notices).toEqual(["squatted"]);
    keeper.close();
    squatter.disconnect();
  }, 30_000);

  test.skipIf(!SECOND)(
    "the holder fails over to the next-ranked instance",
    async () => {
      const room = await Room.create();
      const instances = [
        instance(SIGNAL!, "https://door-a.test", "ed25519.a"),
        instance(SECOND!, "https://door-b.test", "ed25519.b"),
      ];
      const ranked = sdk.pickForRoom(
        instances,
        "signal",
        Uint8Array.from(Buffer.from(room.words.locator, "hex")),
      );
      // The first-ranked instance is down for the holder.
      const dead = {
        ...ranked[0],
        roles: { signal: { url: "ws://127.0.0.1:5999/ws" } },
      };
      const live = [dead, ranked[1]];
      const keeper = room.keeper(room.founder.card.identity, live);
      await keeper.evaluate();
      await until(() => !!keeper.held);
      expect(keeper.held?.origin).toBe(ranked[1].origin);
      // An arrival probes the top three and finds the door at rank 1.
      const arrival = await room.arrival("Failover");
      const entry = await room.enter(arrival, live);
      expect(entry.origin).toBe(ranked[1].origin);
      keeper.close();
    },
    60_000,
  );
});

describe.skipIf(!WORKERS)("the PIN door across three workers", () => {
  test("a holder on worker 1 admits arrivals on workers 2 and 3", async () => {
    const authority = new URL(WORKERS![0]).host;
    const origin = "https://door-w.test";
    const room = await Room.create();
    const keeper = room.keeper(
      room.founder.card.identity,
      [instance(WORKERS![0], origin)],
      { authority },
    );
    await keeper.evaluate();
    await until(() => !!keeper.held);
    for (const url of WORKERS!.slice(1)) {
      const arrival = await room.arrival("Cross-worker");
      const entry = await room.enter(
        arrival,
        [instance(url, origin)],
        room.words.words,
        authority,
      );
      expect(entry.origin).toBe(origin);
    }
    expect(room.view.members).toHaveLength(3);
    keeper.close();
  }, 90_000);
});
