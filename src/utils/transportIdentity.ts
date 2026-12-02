import { assertSigningIdentityId } from "./identityRole";

/**
 * Final transport-construction gate after every preceding async operation.
 * A purge/reset or identity rotation invalidates the captured constructor.
 */
export const assertTransportIdentityCurrent = (
  initialPublicKey: string,
  currentPublicKey: string,
): void => {
  assertSigningIdentityId(currentPublicKey, "Current self signing identity");
  if (currentPublicKey !== initialPublicKey)
    throw new Error("Identity changed during WebRTC transport creation");
};
