import { Sha512Stream } from "../db/sha512Stream";
import { uint8ArrayToHex } from "./uint8array";

export const ROOM_LOCATOR_PATTERN = /^[0-9a-f]{128}$/u;

/** The signaling operator receives only this epoch-specific 64-byte locator. */
export const deriveRoomLocator = (capabilityHex: string): string => {
  if (!/^[0-9a-f]{64}$/u.test(capabilityHex))
    throw new Error("roomUrl must be 32-byte lowercase hex");
  return uint8ArrayToHex(
    new Sha512Stream()
      .update(
        new TextEncoder().encode(
          "p2party/room-locator/v3/mlkem1024-hqc5-v510-v1\0" + capabilityHex,
        ),
      )
      .digest(),
  );
};
