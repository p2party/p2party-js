import wordlist from "./utils/wordlist.json";
import { argon2 } from "./cryptography/mnemonic";
import libcrypto from "./cryptography/libcrypto";
import memory from "./cryptography/memory";
import { secureRandomUint32 } from "./cryptography/random";
import type { LibCrypto } from "./cryptography/libcrypto";

const words = new Set(wordlist);
const utf8 = new TextEncoder();
const domain = "p2party/named-room/v3/mlkem1024-hqc5-v510-v1";
const normalized = (value: string) =>
  value.normalize("NFKC").toLowerCase().normalize("NFKC");

export function normalizeNamedRoomName(value: string): string {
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

export const generateNamedRoomName = (): string => randomWords(2).join("-");
export const generateNamedRoomPin = (): string => randomWords(4).join(" ");

/** Four independent dictionary words. A fifth supplied word checks a spoken transcription. */
export const deriveNamedRoom = (roomName: string, roomPin: string) =>
  deriveRoomWords(domain, roomName, roomPin);

/**
 * The words-to-keys derivation shared by named rooms and the one room's PIN
 * door: Argon2id (64 MiB, two passes) over the four PIN words and the check
 * word, salted by the normalized name under `keyDomain`, then HKDF-SHA-512
 * into a 32-byte capability and a 32-byte PIN key. The check word is the same
 * for every domain, so a spoken fifth word stays valid.
 */
export async function deriveRoomWords(
  keyDomain: string,
  roomName: string,
  roomPin: string,
  /** The page's own libcrypto.wasm: Argon2id then needs no loader or CDN. */
  wasmBinary?: ArrayBuffer | Uint8Array,
) {
  const name = normalizeNamedRoomName(roomName);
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

/** Create a spoken invitation. A guest derives the same keys from its name and words. */
export async function createNamedRoom(name = "") {
  const words = generateNamedRoomPin();
  return {
    ...(await deriveNamedRoom(name.trim() || generateNamedRoomName(), words)),
    words,
  };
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
