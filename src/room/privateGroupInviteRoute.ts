import { BLIND_CHAT_PATH, isBlindInvite } from "./blindChatRoute";
import { isVolunteerInviteFragment } from "./volunteerLimits";
import { ROLLING_VERSION } from "./rollingGroupProtocol";
import { roomPublicOrigin } from "./environment";
import { VOLUNTEER_MAX_SDP } from "./volunteerLimits";
export const LOOKUP_DIRECTORY_KEY = "p2party.lookup-directory.v1";
/** Where a page keeps its rooms across a reload (GroupReload). */
export const GROUP_HANDOFF_KEY = "p2party.groupReload.v4";

/** How a room's link begins (groupEntryLink). */
export const BLIND_GROUP_INVITE_PREFIX = "p2party-group-blind-v5.";
/** How a room's invitation carried by hand begins (rollingInviteLink). */
export const ROLLING_GROUP_INVITE_PREFIX = `p2party-private-group-v${ROLLING_VERSION}.`;

/**
 * Every earlier room link, code and reload handoff. This release opens
 * none of them and reads none of their contents: it only recognises them,
 * so an application can say the room is from an earlier release.
 */
const RETIRED = {
  /** How a code began, bare or as a link's fragment: peer-hosted rooms
   * before version 6, and room links before this release. */
  codes: [/^p2party-private-group-v[1-5]\./u, /^p2party-group-blind-v[1-4]\./u],
  /** How a link's fragment began for the site's words-and-PIN rooms: their
   * capability, one device's address, their name. */
  fragments: [/^v\d+\./u, /^local\./u, /^name(?:-v\d+)?=/u],
  /** Where a tab kept a reload's handoff. */
  handoffs: [
    "p2party.groupReload.v1",
    "p2party.groupReload.v2",
    "p2party.groupReload.v3",
    "p2party.roomReload.v1",
  ],
} as const;

/**
 * Whether a pasted or opened link, a fragment (`#…`) or a bare code names a
 * room this release no longer opens. A link counts on any page of the
 * room's origin. Nothing is decoded or contacted.
 */
export function isRetiredRoomLink(input: string): boolean {
  if (input.length > MAX_EXTENDED_GROUP_CODE + 100) return false;
  const value = input.trim();
  let fragment: string;
  if (value.startsWith("#")) fragment = value.slice(1);
  else if (URL.canParse(value)) {
    const url = new URL(value);
    if (url.origin !== roomPublicOrigin()) return false;
    fragment = url.hash.slice(1);
  } else return RETIRED.codes.some((form) => form.test(value));
  return [...RETIRED.codes, ...RETIRED.fragments].some((form) =>
    form.test(fragment),
  );
}

/**
 * Remove the reload handoffs earlier releases left in this tab's storage.
 * True when there was one: the page was reloaded out of a room of an
 * earlier release, which this release cannot restore. It never throws.
 */
export function forgetRetiredHandoffs(
  storage: () => Storage = () => sessionStorage,
): boolean {
  let found = false;
  try {
    const tab = storage();
    for (const key of RETIRED.handoffs)
      if (tab.getItem(key) !== null) {
        found = true;
        tab.removeItem(key);
      }
  } catch {
    // Private browsing can refuse the page its tab storage.
  }
  return found;
}

export const MAX_GROUP_CODE = 4 * Math.ceil((2 * VOLUNTEER_MAX_SDP + 1024) / 3);
// The largest supported group signature includes the public key and 16,224
// signature bytes. Its base64url representation and the outer code are nested.
export const MAX_EXTENDED_GROUP_CODE = MAX_GROUP_CODE + 32 * 1024;
export const MAX_BLIND_GROUP_CODE = 48 * 1024;
export function isPrivateGroupInviteFragment(hash: string): boolean {
  return (
    hash.startsWith("#" + BLIND_GROUP_INVITE_PREFIX) ||
    hash.startsWith("#" + ROLLING_GROUP_INVITE_PREFIX)
  );
}

/** A page of the room's origin an application opens rooms on: an absolute
 * path, with no query or fragment, that stays on the origin. */
function roomPage(path: string): string {
  const origin = roomPublicOrigin();
  const page = URL.canParse(path, origin) && new URL(path, origin);
  if (
    !path.startsWith("/") ||
    !page ||
    page.origin !== origin ||
    page.pathname !== path ||
    page.search ||
    page.hash
  )
    throw new TypeError(
      "A room page is an absolute path on the room's origin.",
    );
  return path;
}

/**
 * Route the invite locally. The individual decoders validate its contents.
 * A link may open on the origin's root, the form rooms sign, or on `path`,
 * the page an application opens rooms on (for example `/r/`).
 */
export function peerInviteFragment(
  input: string,
  path = "/",
): string | undefined {
  const page = roomPage(path);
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
    if (
      isBlindInvite(hash)
        ? url.pathname !== BLIND_CHAT_PATH
        : url.pathname !== "/" && url.pathname !== page
    )
      return;
  }
  return isPrivateGroupInviteFragment(hash) ||
    isVolunteerInviteFragment(hash) ||
    isBlindInvite(hash)
    ? hash
    : undefined;
}

export function privateGroupInviteFragment(input: string, path = "/") {
  const hash = peerInviteFragment(input, path);
  return hash && isPrivateGroupInviteFragment(hash) ? hash : undefined;
}
