import {
  deriveRoomWords,
  generateNamedRoomName,
  generateNamedRoomPin,
} from "./namedRoom";

/**
 * Keys of the one room's words-and-PIN door (research/plans/2026-12-02/
 * 08-one-room-spec.md, section 2.1).
 *
 * The words and the Argon2id parameters are the named room's; only the
 * domain differs, so a one room's door never shares a key or a locator with
 * a named room of the same words.
 *
 * - `locator = SHA-512("p2party/one-room/locator/v1\0" ‖ hex(capability))`,
 *   128 lowercase hex: the only room value a signaling operator sees. It
 *   depends on the PIN, so a wrong PIN finds no door.
 * - `locatorCommitment = SHA-512("p2party/one-room/locator-commitment/v1\0"
 *   ‖ locator bytes)`: what the room's certified door record holds, so a
 *   member that never typed the words cannot knock.
 * - `pin`: the CPace secret of the door session (section 3.2).
 */
export const ONE_ROOM_KEY_DOMAIN = "p2party/one-room/v1";
const LOCATOR_DOMAIN = "p2party/one-room/locator/v1\0";
const COMMITMENT_DOMAIN = "p2party/one-room/locator-commitment/v1\0";
const utf8 = new TextEncoder();

const toHex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (value: string) =>
  Uint8Array.from(value.match(/../g) ?? [], (h) => parseInt(h, 16));

export type OneRoomDoorKeys = {
  /** The normalized two-word name. */
  name: string;
  capability: Uint8Array;
  /** The door session's PIN secret. */
  pin: Uint8Array;
  checkWord: string;
  /** 128 lowercase hex. */
  locator: string;
  /** 128 lowercase hex. */
  locatorCommitment: string;
};

/** The door's locator for a capability (64 lowercase hex). */
export async function oneRoomLocator(capability: Uint8Array): Promise<string> {
  if (!(capability instanceof Uint8Array) || capability.length !== 32)
    throw Error("A room capability is 32 bytes");
  return toHex(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-512",
        utf8.encode(LOCATOR_DOMAIN + toHex(capability)),
      ),
    ),
  );
}

/** What a certified door record commits to: the hash of the locator. */
export async function oneRoomLocatorCommitment(
  locator: string,
): Promise<string> {
  if (!/^[0-9a-f]{128}$/u.test(locator))
    throw Error("A room locator is 128 lowercase hex");
  const prefix = utf8.encode(COMMITMENT_DOMAIN);
  const input = new Uint8Array(prefix.length + 64);
  input.set(prefix);
  input.set(fromHex(locator), prefix.length);
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-512", input)));
}

/** Derive the door's keys from two words and the four (or five) PIN words. */
export async function deriveOneRoomDoor(
  roomName: string,
  roomPin: string,
  options?: { wasmBinary?: ArrayBuffer | Uint8Array },
): Promise<OneRoomDoorKeys> {
  const derived = await deriveRoomWords(
    ONE_ROOM_KEY_DOMAIN,
    roomName,
    roomPin,
    options?.wasmBinary,
  );
  const locator = await oneRoomLocator(derived.capability);
  return {
    ...derived,
    locator,
    locatorCommitment: await oneRoomLocatorCommitment(locator),
  };
}

/**
 * Fresh words for a door that is turned on: a generated two-word name and a
 * generated four-word PIN, 66 bits in all. A door never takes words a person
 * chose or a named room used: the locator is an offline verifier for the
 * operator that sees it, so the words must be as strong as the generator
 * makes them (docs/one-room.md, "What the locator gives away").
 */
export async function createOneRoomDoor(options?: {
  wasmBinary?: ArrayBuffer | Uint8Array;
}) {
  const pin = generateNamedRoomPin();
  return {
    ...(await deriveOneRoomDoor(generateNamedRoomName(), pin, options)),
    words: pin,
  };
}
