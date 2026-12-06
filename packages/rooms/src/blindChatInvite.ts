import { hostedStores, passPattern } from "./hostedBlindChat";
import { roomPilot } from "./environment";
import { roomBlindRendezvous } from "./services";

import {
  BLIND_CHAT_PATH,
  HOSTED_INVITE_PREFIX,
  COMPACT_INVITE_PREFIX as prefix,
} from "./blindChatRoute";
import { BASE64URL } from "@p2party/protocol";

export type BlindChatInvite = {
  origins: [string, string];
  windowMs: number;
  secret: Uint8Array;
  guestPass?: string;
};
export function validSecretEncoding(
  value: unknown,
  byteLength: number,
): value is string {
  return (
    typeof value === "string" &&
    value.length === Math.ceil((byteLength * 4) / 3) &&
    /^[A-Za-z0-9_-]+$/u.test(value)
  );
}
export function blindSecretBytes(key: string, byteLength = 32) {
  if (!validSecretEncoding(key, byteLength))
    throw Error("Incomplete introduction secret.");
  // As atob read it: the checks above fix the alphabet and the length, and
  // the platform ignores the last character's spare bits.
  return Uint8Array.fromBase64(key, { alphabet: "base64url" });
}
export function blindChatMBPerMinute(
  invite: Pick<BlindChatInvite, "origins" | "windowMs">,
): number {
  return Math.round(
    (invite.origins.length *
      roomBlindRendezvous().profiles.compact.scanBytesPerStore *
      60000) /
      invite.windowMs /
      1e6,
  );
}

function storeOrigin(input: string): string {
  const url = new URL(input.trim());
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  )
    throw Error("Enter an HTTPS store address without a path or credentials.");
  return url.origin;
}
export function blindStoreOrigins(a: string, b: string): [string, string] {
  const origins: [string, string] = [storeOrigin(a), storeOrigin(b)];
  if (origins[0] === origins[1])
    throw Error("Choose two different store addresses.");
  return origins;
}
export function makeBlindInvite(
  a: string,
  b: string,
  windowMs: number,
  secret: Uint8Array,
): BlindChatInvite {
  const origins = blindStoreOrigins(a, b);
  if (
    !roomBlindRendezvous().profiles.compact.windows.includes(windowMs) ||
    secret.length !== 32
  )
    throw Error("Unsupported invitation.");
  return { origins, windowMs, secret };
}
export function blindInviteLink(invite: BlindChatInvite, site: string) {
  const fields = new URLSearchParams({
    a: invite.origins[0],
    b: invite.origins[1],
    w: String(invite.windowMs),
    k: invite.secret.toBase64(BASE64URL),
  });
  if (invite.guestPass) {
    if (
      !passPattern.test(invite.guestPass) ||
      invite.origins.some((o, i) => o !== hostedStores()[i]) ||
      invite.windowMs !== roomPilot().windowMs
    )
      throw Error("Invalid hosted invitation.");
    return new URL(
      BLIND_CHAT_PATH +
        HOSTED_INVITE_PREFIX +
        new URLSearchParams({ k: fields.get("k")!, p: invite.guestPass }),
      site,
    ).href;
  }
  return new URL(BLIND_CHAT_PATH + prefix + fields, site).href;
}
export function readBlindInvite(hash: string): BlindChatInvite {
  const hosted = hash.startsWith(HOSTED_INVITE_PREFIX);
  if ((!hosted && !hash.startsWith(prefix)) || hash.length > 1800)
    throw Error("Incomplete blind chat invitation.");
  const values = new URLSearchParams(
    hash.slice((hosted ? HOSTED_INVITE_PREFIX : prefix).length),
  );
  const key = values.get("k") ?? "";
  if (values.size !== (hosted ? 2 : 4) || !/^[A-Za-z0-9_-]{43}$/u.test(key))
    throw Error("Incomplete blind chat invitation.");
  const bytes = blindSecretBytes(key);
  if (hosted) {
    const guestPass = values.get("p") ?? "";
    if (!passPattern.test(guestPass)) throw Error("Invalid invitation pass.");
    return {
      ...makeBlindInvite(...hostedStores(), roomPilot().windowMs, bytes),
      guestPass,
    };
  }
  return makeBlindInvite(
    values.get("a") ?? "",
    values.get("b") ?? "",
    Number(values.get("w")),
    bytes,
  );
}
