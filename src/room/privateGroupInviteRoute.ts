import { BLIND_CHAT_PATH, isBlindInvite } from "./blindChatRoute";
import { isVolunteerInviteFragment } from "./volunteerLimits";
import { ROLLING_VERSION } from "./rollingGroupProtocol";
import { roomPublicOrigin } from "./environment";
import { VOLUNTEER_MAX_SDP } from "./volunteerLimits";
export const LOOKUP_DIRECTORY_KEY = "p2party.lookup-directory.v1";
export const GROUP_HANDOFF_KEY = "p2party.groupReload.v3";

export const PRIVATE_GROUP_INVITE_PREFIX = "p2party-private-group-v1.";
export const BLIND_GROUP_INVITE_PREFIX = "p2party-group-blind-v4.";
// Version 6 groups commit every certified change to the room's state, so a
// head stands for the whole room. Every earlier peer-hosted group retired
// with no compatibility reader.
export const retiredGroupPrefixes = [
  PRIVATE_GROUP_INVITE_PREFIX,
  "p2party-private-group-v2.",
  "p2party-private-group-v3.",
  "p2party-private-group-v4.",
  "p2party-private-group-v5.",
  "p2party-group-blind-v1.",
  "p2party-group-blind-v2.",
  "p2party-group-blind-v3.",
];
export const ROLLING_GROUP_INVITE_PREFIX = `p2party-private-group-v${ROLLING_VERSION}.`;
export const MAX_GROUP_CODE = 4 * Math.ceil((2 * VOLUNTEER_MAX_SDP + 1024) / 3);
// The largest supported group signature includes the public key and 16,224
// signature bytes. Its base64url representation and the outer code are nested.
export const MAX_EXTENDED_GROUP_CODE = MAX_GROUP_CODE + 32 * 1024;
export const MAX_BLIND_GROUP_CODE = 48 * 1024;
export function isPrivateGroupInviteFragment(hash: string): boolean {
  return (
    hash.startsWith("#" + BLIND_GROUP_INVITE_PREFIX) ||
    retiredGroupPrefixes.some((prefix) => hash.startsWith("#" + prefix)) ||
    hash.startsWith("#" + ROLLING_GROUP_INVITE_PREFIX)
  );
}

/** Route the invite locally. The individual decoders validate its contents. */
export function peerInviteFragment(input: string): string | undefined {
  if (input.length > MAX_EXTENDED_GROUP_CODE + 100) return;
  const value = input.trim();
  let hash: string;
  if (value.startsWith("#") || value.startsWith("p2party-")) {
    hash = value.startsWith("#") ? value : "#" + value;
  } else {
    if (!URL.canParse(value)) return;
    const url = new URL(value);
    if (
      url.origin !== roomPublicOrigin() ||
      url.search ||
      url.username ||
      url.password
    )
      return;
    hash = url.hash;
    if (url.pathname !== (isBlindInvite(hash) ? BLIND_CHAT_PATH : "/")) return;
  }
  return isPrivateGroupInviteFragment(hash) ||
    isVolunteerInviteFragment(hash) ||
    isBlindInvite(hash)
    ? hash
    : undefined;
}

export function privateGroupInviteFragment(input: string) {
  const hash = peerInviteFragment(input);
  return hash && isPrivateGroupInviteFragment(hash) ? hash : undefined;
}
