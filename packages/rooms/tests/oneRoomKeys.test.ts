import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import {
  createOneRoomDoor,
  deriveOneRoomDoor,
  ONE_ROOM_KEY_DOMAIN,
  oneRoomLocatorCommitment,
} from "../src/oneRoomKeys";
import { ENGLISH_WORDLIST as words } from "@p2party/crypto";

describe("one-room door keys", () => {
  test("the locator follows the spec and depends on the PIN", async () => {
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
  });

  test("the door's keys match a vector computed outside the SDK", async () => {
    // Node 26's OpenSSL Argon2id (64 MiB, two passes, one lane, 32 bytes)
    // and HKDF-SHA-512 over the spec's inputs: salt = SHA-512("p2party/
    // one-room/v1\0amber-tiger")[0..16], password "abandonabilityableabout"
    // + check word; HKDF salt "p2party/one-room/v1", info "capability" and
    // "pin". A changed domain, label, salt or Argon2id parameter fails here.
    const door = await deriveOneRoomDoor(
      "Amber Tiger",
      "abandon ability able about",
    );
    expect(ONE_ROOM_KEY_DOMAIN).toBe("p2party/one-room/v1");
    expect(door.checkWord).toBe("slogan");
    expect(Buffer.from(door.capability).toString("hex")).toBe(
      "3caa3a13441e50c0e4000670a067c1cc1860d391bb7feee01962eda0a32b8054",
    );
    expect(Buffer.from(door.pin).toString("hex")).toBe(
      "1f7e353160964921eab44b9fd3519edf31dff6c627caf1067cb493f8c3181128",
    );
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

  test("names and PINs are read in any transcription and refused when wrong", async () => {
    expect(words.length).toBe(2048);
    expect(new Set(words).size).toBe(2048);
    const fresh = await createOneRoomDoor();
    expect(fresh.words.split(" ").every((word) => words.includes(word))).toBe(
      true,
    );
    const typed = await deriveOneRoomDoor(
      "Ｆriday — Poker",
      "Abandon ability able about",
    );
    expect(typed.name).toBe("friday-poker");
    // The check word's label is shared with the old named rooms' vector.
    expect(typed.checkWord).toBe("egg");
    const spoken = await deriveOneRoomDoor(
      "friday_poker",
      "abandon-ability-able-about-egg",
    );
    expect(spoken.locator).toBe(typed.locator);
    for (const bad of ["one", "one two three", "one/key", "one\u200dtwo"])
      await expect(
        deriveOneRoomDoor(bad, "abandon ability able about"),
      ).rejects.toThrow("two words");
    await expect(
      deriveOneRoomDoor("friday poker", "abandon ability able about engine"),
    ).rejects.toThrow("check word");
    await expect(
      deriveOneRoomDoor("friday poker", "abandon ability able typo"),
    ).rejects.toThrow("spelling");
  }, 60000);
});
