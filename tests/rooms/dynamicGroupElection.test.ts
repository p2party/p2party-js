import "./support/environment";
import { describe, expect, it } from "bun:test";
import { GroupElection } from "../../src/rooms/dynamicGroupElection";
import type { DynamicFrame } from "../../src/rooms/dynamicGroupLink";
import { group } from "./support/rollingGroup";

describe("preparing one nominee after coordinator loss", () => {
  async function network(shape: number[][]) {
    const { view, devices } = await group(shape.length),
      ids = devices.map((d) => d.signer.identity);
    const packets: { from: number; to: number; frame: DynamicFrame }[] = [];
    const rooms = devices.map(
      (d, i) =>
        new GroupElection({
          signer: d.signer,
          current: () => view,
          online: (id) => id === ids[i] || shape[i].includes(ids.indexOf(id)),
          neighbors: () => shape[i].map((j) => ids[j]),
          send: async (id, frame) => {
            packets.push({ from: i, to: ids.indexOf(id), frame });
          },
          changed: () => {},
        }),
    );
    return { view, ids, rooms, packets };
  }
  it("chooses the same bridge across independently delivered reports and waits for a preparation quorum", async () => {
    const { view, ids, rooms, packets } = await network([[], [3], [3], [1, 2]]);
    for (const i of [3, 2, 1]) await rooms[i].refresh();
    const held: typeof packets = [];
    let turns = 0;
    while (packets.length) {
      expect(++turns).toBeLessThan(80);
      const { from, to, frame } = packets.pop()!;
      if (frame.kind === "election-prepare") {
        held.push({ from, to, frame });
        continue;
      }
      await rooms[to].receive(ids[from], frame);
    }
    for (const room of rooms.slice(1)) expect(room.selected(view)).toBe(ids[3]);
    expect(rooms[3].prepared(view)).toBe(false);
    for (const { from, to, frame } of held)
      await rooms[to].receive(ids[from], frame);
    expect(rooms[3].prepared(view)).toBe(true);
    expect(rooms[1].prepared(view)).toBe(false);
  });
  it("two isolated votes in a certified four-person room cannot start an election", async () => {
    const { view, ids, rooms, packets } = await network([[], [2], [1], []]);
    for (const room of rooms.slice(1)) await room.refresh();
    while (packets.length) {
      const { from, to, frame } = packets.pop()!;
      await rooms[to].receive(ids[from], frame);
    }
    for (const room of rooms.slice(1)) {
      expect(room.selected(view)).toBeUndefined();
      expect(room.prepared(view)).toBe(false);
    }
  });
});
