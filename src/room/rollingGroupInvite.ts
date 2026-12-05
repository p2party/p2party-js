import { roomPublicOrigin } from "./environment";
import {
  decodePrivateFields,
  encodePrivateFields,
} from "./privateInviteFields";
import {
  ROLLING_GROUP_INVITE_PREFIX,
  retiredGroupPrefixes,
  MAX_EXTENDED_GROUP_CODE as maxCode,
  privateGroupInviteFragment,
} from "./privateGroupInviteRoute";
import { rollingMember, validRollingRoomId } from "./rollingGroupRecords";
import { readSignedLookup, signedLookupFields } from "./roomLookupAuthority";
import { isRollingDigest, ROLLING_VERSION } from "./rollingGroupProtocol";
import { fingerprint } from "./volunteerChannels";
import type {
  DynamicGroupAnswer,
  DynamicGroupContact,
  DynamicGroupInvite,
} from "./dynamicGroupTransport";

const linkPrefix = () => roomPublicOrigin() + "/#";
const replyPrefix = `p2party-private-group-reply-v${ROLLING_VERSION}.`;

export function rollingInviteExpired(
  invite: DynamicGroupInvite,
  now = Date.now(),
) {
  return now >= invite.expiresAt;
}

function packContact(member: DynamicGroupContact): (string | null)[] {
  const card = rollingMember(member);
  return [
    card.identity,
    card.fingerprint,
    card.name ? encodeURIComponent(card.name) : null,
  ];
}
function unpackContact(value: unknown): DynamicGroupContact {
  if (!Array.isArray(value) || value.length !== 3)
    throw Error("Incomplete group contact.");
  const [identity, fingerprint, encoded] = value;
  if (encoded !== null && (typeof encoded !== "string" || encoded.length > 384))
    throw Error("Invalid group member name.");
  return rollingMember({
    identity,
    fingerprint,
    ...(encoded === null ? {} : { name: decodeURIComponent(encoded) }),
  });
}
function checkSdp(
  card: DynamicGroupContact,
  description: DynamicGroupInvite["description"],
  kind: "offer" | "answer",
) {
  if (
    fingerprint(description, kind) !== card.fingerprint ||
    !/^[\t\n\r\x20-\x7e]+$/u.test(description.sdp)
  )
    throw Error("The group contact and connection certificate do not match.");
}
function rawInvite(input: string): string {
  if (input.length > maxCode + 100) throw Error("This invitation is too long.");
  return privateGroupInviteFragment(input)?.slice(1) ?? "";
}
export function isRollingInvite(input: string): boolean {
  return rawInvite(input).startsWith(ROLLING_GROUP_INVITE_PREFIX);
}
export function isRetiredRollingInvite(input: string): boolean {
  const raw = rawInvite(input);
  return retiredGroupPrefixes.some((prefix) => raw.startsWith(prefix));
}
function validateInvite(invite: DynamicGroupInvite): DynamicGroupInvite {
  if (
    invite.version !== ROLLING_VERSION ||
    !validRollingRoomId(invite.groupId) ||
    !validRollingRoomId(invite.id) ||
    !isRollingDigest(invite.anchor) ||
    !isRollingDigest(invite.head) ||
    !Number.isSafeInteger(invite.expiresAt) ||
    invite.expiresAt <= 0 ||
    invite.expiresAt > 8_640_000_000_000_000
  )
    throw Error("Invalid invitation details.");
  checkSdp(invite.coordinator, invite.description, "offer");
  return invite;
}
export function rollingInviteLink(value: DynamicGroupInvite): string {
  const invite = validateInvite(value);
  return (
    linkPrefix() +
    encodePrivateFields(ROLLING_GROUP_INVITE_PREFIX, [
      ROLLING_VERSION,
      invite.groupId,
      invite.id,
      invite.anchor,
      invite.head,
      invite.expiresAt,
      packContact(invite.coordinator),
      invite.description.sdp,
      invite.lookup ? signedLookupFields(invite.lookup) : null,
      invite.served?.length ? invite.served : null,
    ])
  );
}
/** Origins of the signed directory where the room's door was served: a
 * newcomer keeps their operators out of ICE before it holds the chain. */
function readServed(value: unknown): string[] | undefined {
  if (value === null || value === undefined) return undefined;
  if (
    !Array.isArray(value) ||
    value.length > 16 ||
    !value.every(
      (origin) =>
        typeof origin === "string" &&
        origin.length <= 512 &&
        URL.canParse(origin) &&
        new URL(origin).origin === origin,
    )
  )
    throw Error("Invalid door operators in the invitation.");
  return value as string[];
}
export function readRollingInvite(input: string): DynamicGroupInvite {
  const raw = rawInvite(input);
  const fields = decodePrivateFields(raw, ROLLING_GROUP_INVITE_PREFIX, maxCode);
  if (fields.shift() !== ROLLING_VERSION)
    throw Error("Invalid private group protocol version.");
  const [groupId, id, anchor, head, expiresAt, contact, sdp, lookup, served] =
    fields;
  if (
    fields.length !== 9 ||
    !validRollingRoomId(groupId) ||
    !validRollingRoomId(id) ||
    typeof anchor !== "string" ||
    typeof head !== "string" ||
    typeof expiresAt !== "number" ||
    typeof sdp !== "string"
  )
    throw Error("This is not a complete group invitation.");
  return validateInvite({
    version: ROLLING_VERSION,
    groupId,
    id,
    anchor,
    head,
    expiresAt,
    coordinator: unpackContact(contact),
    description: { type: "offer", sdp },
    ...(lookup === null ? {} : { lookup: readSignedLookup(lookup) }),
    ...(readServed(served) && { served: readServed(served) }),
  });
}
export function rollingLookupBinding(invite: DynamicGroupInvite) {
  return ["hand-carried", rollingInviteLink({ ...invite, lookup: undefined })];
}
function validateReply(
  answer: DynamicGroupAnswer,
  invite: DynamicGroupInvite,
  now: number,
) {
  if (
    rollingInviteExpired(invite, now) ||
    invite.version !== ROLLING_VERSION ||
    answer.version !== ROLLING_VERSION ||
    answer.id !== invite.id ||
    answer.groupId !== invite.groupId ||
    answer.member.identity === invite.coordinator.identity ||
    answer.member.fingerprint === invite.coordinator.fingerprint
  )
    throw Error("This reply does not match the current invitation.");
  checkSdp(answer.member, answer.description, "answer");
}
export function rollingReplyText(
  answer: DynamicGroupAnswer,
  invite: DynamicGroupInvite,
  now = Date.now(),
): string {
  validateReply(answer, invite, now);
  return encodePrivateFields(replyPrefix, [
    ROLLING_VERSION,
    answer.groupId,
    answer.id,
    invite.anchor,
    invite.head,
    packContact(answer.member),
    answer.description.sdp,
  ]);
}
export function readRollingReply(
  input: string,
  invite: DynamicGroupInvite,
  now = Date.now(),
): DynamicGroupAnswer {
  if (input.length > maxCode + 100) throw Error("This reply is too long.");
  const fields = decodePrivateFields(input.trim(), replyPrefix, maxCode);
  const [version, groupId, id, anchor, head, contact, sdp] = fields;
  if (
    fields.length !== 7 ||
    version !== ROLLING_VERSION ||
    groupId !== invite.groupId ||
    id !== invite.id ||
    anchor !== invite.anchor ||
    head !== invite.head ||
    typeof sdp !== "string"
  )
    throw Error("This reply belongs to a different invitation.");
  const answer: DynamicGroupAnswer = {
    version: ROLLING_VERSION,
    groupId: invite.groupId,
    id: invite.id,
    member: unpackContact(contact),
    description: { type: "answer", sdp },
  };
  validateReply(answer, invite, now);
  return answer;
}
