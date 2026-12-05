import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { deriveNamedRoom } from "../src/namedRoom";
import {
  createOneRoomDoor,
  deriveOneRoomDoor,
  oneRoomLocatorCommitment,
} from "../src/oneRoomKeys";

describe("one-room door keys", () => {
  test("the locator follows the spec, depends on the PIN and differs from the named room's", async () => {
    const door = await deriveOneRoomDoor(
      "Amber Tiger",
      "abandon ability able about",
    );
    expect(door.name).toBe("amber-tiger");
    const hex = Buffer.from(door.capability).toString("hex");
    expect(door.locator).toBe(
      createHash("sha512")
        .update("p2party/one-room/locator/v1\0" + hex, "utf8")
        .digest("hex"),
    );
    expect(door.locatorCommitment).toBe(
      createHash("sha512")
        .update(
          Buffer.concat([
            Buffer.from("p2party/one-room/locator-commitment/v1\0", "utf8"),
            Buffer.from(door.locator, "hex"),
          ]),
        )
        .digest("hex"),
    );
    expect(await oneRoomLocatorCommitment(door.locator)).toBe(
      door.locatorCommitment,
    );
    // The same words with the check word give the same door.
    const spoken = await deriveOneRoomDoor(
      "amber tiger",
      `abandon ability able about ${door.checkWord}`,
    );
    expect(spoken.locator).toBe(door.locator);
    // A wrong PIN finds another locator: no door.
    const wrong = await deriveOneRoomDoor(
      "amber tiger",
      "abandon ability able above",
    );
    expect(wrong.locator).not.toBe(door.locator);
    // The named room of the same words shares no key.
    const named = await deriveNamedRoom(
      "amber tiger",
      "abandon ability able about",
    );
    expect(Buffer.from(named.capability)).not.toEqual(
      Buffer.from(door.capability),
    );
    expect(Buffer.from(named.pin)).not.toEqual(Buffer.from(door.pin));
    expect(named.checkWord).toBe(door.checkWord);
  });

  test("a door turned on gets fresh words", async () => {
    const [a, b] = await Promise.all([
      createOneRoomDoor(),
      createOneRoomDoor(),
    ]);
    expect(a.words.split(" ")).toHaveLength(4);
    expect(a.locator).not.toBe(b.locator);
    expect((await deriveOneRoomDoor(a.name, a.words)).locatorCommitment).toBe(
      a.locatorCommitment,
    );
  });
});
