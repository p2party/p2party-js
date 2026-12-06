import "./support/environment";
import { describe, expect, test } from "bun:test";
import {
  privateGroupBinding,
  privateGroupRoster,
  PRIVATE_GROUP_SEATS,
  validatePrivateGroupContact,
  type PrivateGroupContact,
} from "../../src/rooms/privateGroupRoster";
import {
  groupSequence,
  groupPayload,
  PrivateGroupReceiveWindow,
} from "../../src/rooms/privateGroupDelivery";
const groupId = "ab".repeat(16);
const cards: PrivateGroupContact[] = PRIVATE_GROUP_SEATS.map((seat, i) => ({
  version: 1,
  groupId,
  seat,
  identity: String(i + 1).repeat(64),
  fingerprint: String(i + 4).repeat(64),
}));
describe("private three-person group", () => {
  test("one canonical roster binds all three pins to every pairwise handshake", () => {
    const h = privateGroupBinding(privateGroupRoster(cards[0], cards));
    const g = privateGroupBinding(
      privateGroupRoster(cards[1], [cards[2], cards[0], cards[1]]),
    );
    expect(h).toEqual(g);
    expect(
      privateGroupBinding(
        privateGroupRoster(cards[1], [
          cards[0],
          cards[1],
          { ...cards[2], identity: "0".repeat(64) },
        ]),
      ),
    ).not.toEqual(g);
    expect(() =>
      privateGroupRoster(cards[0], [cards[1], cards[1], cards[2]]),
    ).toThrow();
    expect(() =>
      privateGroupRoster(cards[0], [
        ...cards.slice(0, 2),
        { ...cards[2], fingerprint: cards[0].fingerprint },
      ]),
    ).toThrow();
    expect(() =>
      validatePrivateGroupContact(cards[0], groupId, "guest1"),
    ).toThrow();
  });
  test("a fourth identity cannot take an independently pinned seat", () => {
    expect(() =>
      privateGroupRoster({ ...cards[2], identity: "a".repeat(64) }, cards),
    ).toThrow("missing");
  });
  test("duplicate messages arriving across routes are displayed once in bounded state", () => {
    const w = new PrivateGroupReceiveWindow();
    expect(w.accept(4n)).toBe("new");
    expect(w.accept(2n)).toBe("new");
    expect(w.accept(2n)).toBe("duplicate");
    expect(w.accept(3n)).toBe("new");
    expect(w.accept(4n)).toBe("duplicate");
    expect(w.accept(130n)).toBe("new");
    expect(w.accept(4n)).toBe("stale");
    expect(w.accept(129n)).toBe("new");
    expect(() => w.accept(0n)).toThrow();
  });
  test("message IDs encode canonically beyond 32 bits", () => {
    const number = (1n << 40n) + 9n,
      payload = groupPayload(number, Uint8Array.of(42));
    expect(groupSequence(payload)).toBe(number);
    expect([...payload.subarray(8)]).toEqual([42]);
    expect(groupSequence(groupPayload(number))).toBe(number);
    expect(() => groupSequence(Uint8Array.of(9))).toThrow();
  });
});
