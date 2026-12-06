export const VOLUNTEER_INTRO_MS = 10 * 60 * 1000;
export const VOLUNTEER_DEFAULT_BYTES = 256 * 1024;
export const VOLUNTEER_MAX_BYTES = 512 * 1024;
export const VOLUNTEER_MAX_SDP = 24 * 1024;
export const VOLUNTEER_MAX_TEXT_BYTES = 4096;
export const VOLUNTEER_OFFER_PREFIX = "p2party-volunteer-offer-v2.";
export const isVolunteerInviteFragment = (hash: string) =>
  hash.startsWith("#" + VOLUNTEER_OFFER_PREFIX) ||
  hash.startsWith("#p2party-volunteer-offer-v1.");
