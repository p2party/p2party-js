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
      ["friday_poker", "abandon-ability-able-about-firm"],
    ] as const) {
      const result = await deriveNamedRoom(name, pin);
      expect(result.name).toBe("friday-poker");
      expect(result.checkWord).toBe("firm");
      expect(Buffer.from(result.capability).toString("hex")).toBe(
        "002c7866d16c34128aea28a32523ec85e3c6f002514364eff545c12c45241ffa",
      );
      expect(Buffer.from(result.pin).toString("hex")).toBe(
        "8c227a7eb4661344c7fbc9228470b8d37c381dde307d5f4ff8ee50b1eb8e1b06",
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
