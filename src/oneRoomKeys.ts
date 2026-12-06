import wordlist from "./utils/wordlist.json";
import { argon2 } from "./cryptography/mnemonic";
import libcrypto from "./cryptography/libcrypto";
import memory from "./cryptography/memory";
import { secureRandomUint32 } from "./cryptography/random";
import type { LibCrypto } from "./cryptography/libcrypto";

/**
 * Keys of the one room's words-and-PIN door (research/plans/2026-12-02/
 * 08-one-room-spec.md, section 2.1).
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

const words = new Set(wordlist);
const normalized = (value: string) =>
  value.normalize("NFKC").toLowerCase().normalize("NFKC");

function normalizeRoomName(value: string): string {
  if (typeof value !== "string" || value.length > 160)
    throw Error("Enter a two-word room name.");
  const name = normalized(value)
    .replace(/[\p{Z}\p{Pd}_]+/gu, "-")
    .replace(/^-|-$/gu, "");
  if (!/^[\p{L}\p{N}]+-[\p{L}\p{N}]+$/u.test(name) || [...name].length > 40)
    throw Error(
      "Use two words for the room name, up to 40 characters together.",
    );
  return name;
}

function randomWords(count: number): string[] {
  const picks = crypto.getRandomValues(new Uint16Array(count));
  try {
    return Array.from(picks, (pick) => wordlist[pick & 2047]!);
  } finally {
    picks.fill(0);
  }
}

const generateRoomName = (): string => randomWords(2).join("-");
const generateRoomPin = (): string => randomWords(4).join(" ");

/**
 * The door's words-to-keys derivation: Argon2id (64 MiB, two passes) over the
 * four PIN words and the check word, salted by the normalized name under
 * `keyDomain`, then HKDF-SHA-512 into a 32-byte capability and a 32-byte PIN
 * key.
 */
async function deriveRoomWords(
  keyDomain: string,
  roomName: string,
  roomPin: string,
  /** The page's own libcrypto.wasm: Argon2id then needs no loader or CDN. */
  wasmBinary?: ArrayBuffer | Uint8Array,
) {
  const name = normalizeRoomName(roomName);
  if (typeof roomPin !== "string" || roomPin.length > 150)
    throw Error("Enter the four-word room PIN.");
  const list = normalized(roomPin)
    .trim()
    .split(/[\s\p{Pd}_]+/u);
  if (
    (list.length !== 4 && list.length !== 5) ||
    !list.every((word) => words.has(word))
  )
    throw Error("Check the spelling of the four PIN words.");
  const four = list.slice(0, 4).join("-");
  // The check word's label is older than the door. It is kept byte for byte:
  // it fixes which fifth word a spoken PIN carries.
  const checkInput = utf8.encode(
    "p2party/named-room/check-word/v3\0" + name + "\0" + four,
  );
  let secret: Uint8Array | undefined;
  try {
    const checkHash = new DataView(
      await crypto.subtle.digest("SHA-512", checkInput),
    );
    const checkWord = wordlist[checkHash.getUint16(0) & 2047]!;
    if (list.length === 5 && list[4] !== checkWord)
      throw Error(
        "The check word does not match. Check the room name and PIN.",
      );
    const salt = new Uint8Array(
      await crypto.subtle.digest(
        "SHA-512",
        utf8.encode(keyDomain + "\0" + name),
      ),
    ).subarray(0, 16);
    // All PIN words are ASCII. The existing libsodium/WASM KDF normalizes
    // them identically on every platform (Argon2id v1.3, 64 MiB, two passes).
    const password = four.replaceAll("-", "") + checkWord;
    secret = await argon2(
      password,
      salt,
      wasmBinary && (await argon2Module(wasmBinary, password)),
    );
    const key = await crypto.subtle.importKey(
      "raw",
      Uint8Array.from(secret),
      "HKDF",
      false,
      ["deriveBits"],
    );
    const expand = async (label: string, bits: number) =>
      new Uint8Array(
        await crypto.subtle.deriveBits(
          {
            name: "HKDF",
            hash: "SHA-512",
            salt: utf8.encode(keyDomain),
            info: utf8.encode(label),
          },
          key,
          bits,
        ),
      );
    const [capability, pin] = await Promise.all([
      expand("capability", 256),
      expand("pin", 256),
    ]);
    return { name, capability, pin, checkWord };
  } finally {
    secret?.fill(0);
    checkInput.fill(0);
  }
}

/** A libcrypto instance with Argon2id's 64 MiB, built from given bytes. */
async function argon2Module(
  wasmBinary: ArrayBuffer | Uint8Array,
  password: string,
): Promise<LibCrypto> {
  const bytes =
    wasmBinary instanceof ArrayBuffer
      ? wasmBinary.slice(0)
      : wasmBinary.buffer.slice(
          wasmBinary.byteOffset,
          wasmBinary.byteOffset + wasmBinary.byteLength,
        );
  return (await libcrypto({
    wasmBinary: bytes as ArrayBuffer,
    wasmMemory: memory.argon2Memory(new TextEncoder().encode(password).length),
    getRandomValue: secureRandomUint32,
  })) as LibCrypto;
}

/** The door's locator for a capability (64 lowercase hex). */
export async function oneRoomLocator(capability: Uint8Array): Promise<string> {
  if (!(capability instanceof Uint8Array) || capability.length !== 32)
    throw Error("A room capability is 32 bytes");
  return new Uint8Array(
    await crypto.subtle.digest(
      "SHA-512",
      utf8.encode(LOCATOR_DOMAIN + capability.toHex()),
    ),
  ).toHex();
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
  input.set(Uint8Array.fromHex(locator), prefix.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-512", input)).toHex();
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
 * chose: the locator is an offline verifier for the
 * operator that sees it, so the words must be as strong as the generator
 * makes them (docs/one-room.md, "What the locator gives away").
 */
export async function createOneRoomDoor(options?: {
  wasmBinary?: ArrayBuffer | Uint8Array;
}) {
  const pin = generateRoomPin();
  return {
    ...(await deriveOneRoomDoor(generateRoomName(), pin, options)),
    words: pin,
  };
}
