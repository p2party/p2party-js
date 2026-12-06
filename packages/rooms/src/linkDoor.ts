/**
 * The door of an invitation link: the server-guided way into the same room
 * for a guest whose private introduction fails or is slow.
 *
 * While a room's invitation link is live, its coordinator holds an ordinary
 * protocol-8 door at the signal role of the operator that already runs that
 * invitation's introductions. Nothing about it is typed or certified: the
 * door's locator, its session secret and the key that proves its holder all
 * come from the link's own 256-bit secret, through HKDF-SHA-512 with a salt
 * of their own. So:
 *
 * - the operator cannot guess them, and needs no slow derivation to resist
 *   guessing: there is no Argon2 run, on either end;
 * - they say nothing about the link's introduction through the stores,
 *   whose values come from the same secret by other derivations;
 * - whoever holds the link can hold that door. That denies the door, and
 *   nothing more: a guest answers only the coordinator its link names, or a
 *   successor the room proves from the link's head (linkAdmission.ts).
 */
import {
  oneRoomLocator,
  oneRoomLocatorCommitment,
  type OneRoomDoorKeys,
} from "./oneRoomKeys";
import { blindSecretBytes } from "./blindChatInvite";
import { ed25519PrivateKey } from "./ed25519Seed";
import { type DoorSigningKey } from "./doorSignaling";
import { hostedStores } from "./hostedBlindChat";
import {
  DOOR_RECORD_SUITE,
  doorRecord,
  type DoorRecord,
} from "./rollingGroupRecords";
import { fromBase64Url } from "@p2party/protocol";

/** What a door session needs of a door, wherever it comes from: typed
 * words (Argon2id, then HKDF) or a link's secret (HKDF alone). */
export type DoorKeys = Pick<
  OneRoomDoorKeys,
  "pin" | "locator" | "locatorCommitment"
>;
/** A link's door: its keys, the key that proves its holder, and the record
 * a holder presents in its hello. */
export type LinkDoor = {
  keys: DoorKeys;
  doorKey: DoorSigningKey;
  record: DoorRecord;
};

const utf8 = new TextEncoder();
/** The salt of every value a link's door derives from the link's secret. */
export const LINK_DOOR_DOMAIN = "p2party/link-door/v1";

/**
 * Derive a link's door from the link's secret (unpadded base64url of 32
 * bytes). With `HKDF-SHA-512(secret, salt = "p2party/link-door/v1", info)`:
 * info `capability` gives the 32 bytes the locator is made from, as a typed
 * door's capability is; `pin` the door session's secret; `door-key` the
 * seed of the Ed25519 key that proves the holder to the signaling server
 * and signs its hello. `issuer` is the coordinator the link names.
 */
export async function deriveLinkDoor(
  secret: string,
  issuer: string,
): Promise<LinkDoor> {
  const bytes = blindSecretBytes(secret);
  const derived: Uint8Array[] = [];
  try {
    const base = await crypto.subtle.importKey("raw", bytes, "HKDF", false, [
      "deriveBits",
    ]);
    const derive = async (info: string) => {
      const out = new Uint8Array(
        await crypto.subtle.deriveBits(
          {
            name: "HKDF",
            hash: "SHA-512",
            salt: utf8.encode(LINK_DOOR_DOMAIN),
            info: utf8.encode(info),
          },
          base,
          256,
        ),
      );
      derived.push(out);
      return out;
    };
    const [capability, pin, seed] = await Promise.all([
      derive("capability"),
      derive("pin"),
      derive("door-key"),
    ]);
    const privateKey = await ed25519PrivateKey(seed, true);
    const { x } = await crypto.subtle.exportKey("jwk", privateKey);
    if (typeof x !== "string") throw Error("The door key has no public key.");
    const locator = await oneRoomLocator(capability);
    const locatorCommitment = await oneRoomLocatorCommitment(locator);
    return {
      keys: { pin: Uint8Array.from(pin), locator, locatorCommitment },
      doorKey: { publicKey: fromBase64Url(x), privateKey },
      record: linkDoorRecord(locatorCommitment, x, issuer),
    };
  } finally {
    bytes.fill(0);
    for (const value of derived) value.fill(0);
  }
}

/**
 * What the holder of a link's door presents in its hello, in the shape of
 * a certified door record. It is certified by nothing: both ends derive it
 * from the link, and an arrival accepts only the one it derived itself.
 */
function linkDoorRecord(
  locatorCommitment: string,
  doorKey: string,
  issuer: string,
): DoorRecord {
  return doorRecord({
    state: "on",
    epoch: 1,
    suite: DOOR_RECORD_SUITE,
    locatorCommitment,
    doorKey,
    by: issuer,
  });
}
/** The same door record, field by field. */
export const sameDoorRecord = (a: DoorRecord, b: DoorRecord) =>
  a.state === b.state &&
  a.epoch === b.epoch &&
  a.suite === b.suite &&
  a.locatorCommitment === b.locatorCommitment &&
  a.doorKey === b.doorKey &&
  a.by === b.by;

/** The part of an invitation that says who runs its introductions. */
type IntroducedBy = {
  service?:
    | {
        kind: "operators";
        operators: readonly { key: string; origin: string }[];
      }
    | { kind: "custom"; origins: readonly string[] }
    | { kind: "reserved" };
};
/**
 * The origin an invitation names for the operator that holds its door: the
 * first operator's, or that of the stores it uses (its first custom store,
 * or the hosted stores). Every member that knows the invitation keeps that
 * operator out of its lookup servers from the invitation alone (R1), before
 * or without the signed directory.
 */
export function linkDoorOrigin(entry: IntroducedBy): string | undefined {
  const { service } = entry;
  return service?.kind === "operators"
    ? service.operators[0]?.origin
    : service?.kind === "custom"
      ? service.origins[0]
      : hostedStores()[0];
}
/**
 * Where a link's door is held: the signal instances of the operator that
 * runs the link's introductions, found in the signed directory by that
 * operator's key. An invitation that names operators names the first one's
 * key; one that uses stores names their origin, and the directory entry at
 * that origin names the key. No such entry: the link has no door.
 */
export function linkDoorInstances<
  Instance extends {
    origin: string;
    operator: { key: string };
    roles: { signal?: unknown };
  },
>(entry: IntroducedBy, directory: readonly Instance[]): Instance[] {
  const { service } = entry;
  const key =
    service?.kind === "operators"
      ? service.operators[0]?.key
      : directory.find((instance) => instance.origin === linkDoorOrigin(entry))
          ?.operator.key;
  return key === undefined
    ? []
    : directory.filter(
        (instance) => instance.operator.key === key && !!instance.roles.signal,
      );
}
