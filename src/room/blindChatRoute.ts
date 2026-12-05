export const BLIND_CHAT_PATH = "/blind-chat/";
export const HOSTED_INVITE_PREFIX = "#blind-v5&";
export const COMPACT_INVITE_PREFIX = "#blind-v4&";
export const isRetiredBlindInvite = (hash: string) =>
  /^#blind-v[1-3]&/u.test(hash);

export const isBlindInvite = (hash: string) =>
  hash.startsWith(HOSTED_INVITE_PREFIX) ||
  hash.startsWith(COMPACT_INVITE_PREFIX) ||
  isRetiredBlindInvite(hash);
