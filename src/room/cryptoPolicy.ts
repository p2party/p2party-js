import { type RoomCryptoPolicy } from "./environment";
import { roomCryptoPolicy } from "./services";

export function signingAlgorithmEnabled(
  suite: string,
  allowed: RoomCryptoPolicy = roomCryptoPolicy(),
) {
  return allowed.identity.includes(suite);
}

/** The reviewed release can retire a parameter set or a shared dependency.
 * A room's authenticated policy is immutable, including when a tab rejoins. */
export function roomCryptoEnabled(
  room: Readonly<{ wireVersion: number; authMode: string; pqMode: string }>,
  allowed: RoomCryptoPolicy = roomCryptoPolicy(),
  requiredSigningSuite?: string,
) {
  return (
    room.wireVersion === 4 &&
    (requiredSigningSuite
      ? signingAlgorithmEnabled(requiredSigningSuite, allowed)
      : allowed.identity.length > 0) &&
    allowed.keyAgreement.includes("X25519") &&
    (room.authMode === "nopin" ||
      (room.authMode === "pin" &&
        allowed.pinAuthentication.includes("CPace"))) &&
    allowed.hybridSuites.includes(room.pqMode)
  );
}
