import { describe, expect, test } from "bun:test";
import {
  deriveNamedRoom,
  createNamedRoom,
  generateNamedRoomName,
  generateNamedRoomPin,
  normalizeNamedRoomName,
} from "../../src/namedRoom";
import words from "../../src/utils/wordlist.json";

describe("spoken room invitations", () => {
  test("two public words and four independent dictionary draws", () => {
    expect(words.length).toBe(2048);
    expect(new Set(words).size).toBe(2048);
    const name = generateNamedRoomName();
    expect(normalizeNamedRoomName(name)).toBe(name);
    const pin = generateNamedRoomPin().split(" ");
    expect(pin.length).toBe(4);
    expect(pin.every((word) => words.includes(word))).toBe(true);
    for (const bad of ["one", "one two three", "one/key", "one\u200dtwo"])
      expect(() => normalizeNamedRoomName(bad)).toThrow();
  });

  test("the only new-room profile reopens from exactly what the creator shares", async () => {
    const room = await createNamedRoom();
    const guest = await deriveNamedRoom(room.name, room.words);
    expect(guest.capability).toEqual(room.capability);
    expect(guest.pin).toEqual(room.pin);
    expect(room.words.split(" ")).toHaveLength(4);
  }, 60000);

  // Independently calculated with Node/OpenSSL Argon2id and HKDF.
  test("worker and native implementations agree, including optional check word", async () => {
    for (const [name, pin] of [
      ["Ｆriday — Poker", "Abandon ability able about"],
      ["friday_poker", "abandon-ability-able-about-egg"],
    ] as const) {
      const result = await deriveNamedRoom(name, pin);
      expect(result.name).toBe("friday-poker");
      expect(result.checkWord).toBe("egg");
      expect(Buffer.from(result.capability).toString("hex")).toBe(
        "1b2f742bb80f39c5892c38dfe4425824ede013496e94b0055762a7a5de61ecb5",
      );
      expect(Buffer.from(result.pin).toString("hex")).toBe(
        "6c7517f643fbd199a28f742f0ec3ba1584b2efbd57450114fb96b3b25d078a1e",
      );
    }
    await expect(
      deriveNamedRoom("friday poker", "abandon ability able about engine"),
    ).rejects.toThrow("check word");
    await expect(
      deriveNamedRoom("friday poker", "abandon ability able typo"),
    ).rejects.toThrow("spelling");
  }, 60000);
});
