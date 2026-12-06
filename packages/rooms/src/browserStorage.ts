/**
 * Where the rooms keep things in a browser, by name. The modules that write
 * them take their names from here, and `purge()` (src/purge.ts) removes
 * every one. The account identity's database is `dbName` of
 * `packages/session/src/db/getDB.ts`; the session's database worker deletes
 * it, and the rooms' databases and directories that `purge()` passes to
 * `purgeStorage` of `@p2party/session/identity`.
 */

/** IndexedDB: the rooms a page keeps across a reload (GroupReload). */
export const ROOM_RELOAD_DATABASE = "p2party-private-group-reload";

/** The origin-private directory where received files are written. */
export const ROOM_FILES_DIRECTORY = "p2party-room-files";

/** The origin-private directories where releases before 0.24.0-room.7
 * wrote the files the named rooms received. Nothing writes there now. */
export const RETIRED_FILE_DIRECTORIES = [
  "p2party-reassembled-v26",
  "p2party-reassembled-v25",
  "p2party-reassembled",
] as const;

/** What `purge()` (src/purge.ts) has the session's database worker delete
 * for the rooms: their reload database and every directory of received
 * files. */
export const ROOM_PURGE_TARGETS = {
  databases: [ROOM_RELOAD_DATABASE],
  fileDirectories: [ROOM_FILES_DIRECTORY, ...RETIRED_FILE_DIRECTORIES],
} as const;

/** localStorage: the lookup servers a page was given (roomLookup). */
export const LOOKUP_DIRECTORY_KEY = "p2party.lookup-directory.v1";

/** localStorage: the introduction operators a page chose. */
export const INTRODUCTION_OPERATORS_KEY = "p2party.introduction-operators.v1";

/** sessionStorage: where a page keeps its rooms' snapshots across a reload
 * (GroupReload `snapshot`), so that `purge()` removes them. The room never
 * reads or writes it; p2party.com keeps its snapshots here, as 0.24.1 did. */
export const GROUP_HANDOFF_KEY = "p2party.groupReload.v4";

/** sessionStorage: where earlier releases kept a reload's handoff, which
 * `purge()` removes too. */
export const RETIRED_HANDOFF_KEYS = [
  "p2party.groupReload.v1",
  "p2party.groupReload.v2",
  "p2party.groupReload.v3",
  "p2party.roomReload.v1",
] as const;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
/** Hex as those releases' `isHexadecimal` read it (an optional 0x or 0h,
 * either case), of one of `lengths` when any are given. */
const hex = (value: string, ...lengths: number[]) =>
  (!lengths.length || lengths.includes(value.length)) &&
  /^(?:0[xh])?[0-9a-f]+$/iu.test(value);
/** Base64 in either alphabet, padded or not. */
const base64 = (value: string) => /^[A-Za-z0-9+/_-]+={0,2}$/u.test(value);
/** A PEM block as 0.2.7 wrote one: its base64 on one line. */
const pem = (value: string, label: string) =>
  value.startsWith(`-----BEGIN ${label}-----\n`) &&
  value.endsWith(`\n-----END ${label}-----`) &&
  base64(value.slice(label.length + 17, -(label.length + 15)));

/**
 * localStorage rows of releases before 0.24.0-room.7, under generic names an
 * application may use too: the signaling identity and its challenge.
 * A row is ours, and the purge removes it, when its value has a form one of
 * those releases wrote: "" (every release's identity reset) or the forms
 * below. An application's own row under the same name stays, except under
 * `secretKey`, which held the plaintext account key: there anything that
 * may be key material goes (hex or base64 of any length, or a value with a
 * PEM block), and only a value that is none of these stays.
 *
 * The forms are read from the writers in `src/reducers/keyPairSlice.ts` and
 * `src/middleware/keyPairListenerMiddleware.ts` of every release from 0.2.7,
 * the first that kept anything there (September 2024), to 0.24.0-room.6:
 * the tags v0.14.10 to v0.23.0 (`git show v0.23.0:src/middleware/keyPairListenerMiddleware.ts`),
 * the commits of 0.2.7 to 0.14.9 (the first 0.2.7 kept an RSA-PSS key pair
 * in PEM; the later 0.2.7 to 0.4.12 kept nothing; 0.4.13 on, Ed25519 keys
 * in hex), and 0.24.0-room.0 to room.6, which wrote what 0.23.0 did. They
 * are written out here rather than taken from today's validators: they
 * describe what was written then.
 */
const RETIRED_LOCAL_ROWS: Readonly<Record<string, (value: string) => boolean>> =
  {
    // 0.2.7: an RSA public key in PEM. 0.4.13 on: Ed25519 (32 bytes); from
    // 0.18.0 also a post-quantum signing identity, suite byte 01 or 02 and
    // a fingerprint of 32 bytes (0.18.x) or 64 (0.19.0 on).
    publicKey: (value) =>
      pem(value, "PUBLIC KEY") ||
      hex(value, 64) ||
      (/^0[12]/u.test(value) && hex(value, 66, 130)),
    // 0.2.7: an RSA private key in PEM. 0.4.13 to 0.9.2: the Ed25519
    // secret key in hex (64 bytes). Any other key material goes too.
    secretKey: (value) =>
      hex(value) || base64(value) || /-----BEGIN [^\r\n]*-----/u.test(value),
    peerId: (value) => UUID.test(value),
    challengeId: (value) => UUID.test(value),
    challenge: (value) => hex(value, 64),
    // 0.2.7: RSA-PSS (512 bytes). 0.4.13 on: Ed25519 (64 bytes); from
    // 0.18.0 also a post-quantum proof: suite byte, public key and
    // signature (ML-DSA-65: 1 + 1952 + 3309 bytes; SLH-DSA-SHA2-192s:
    // 1 + 48 + 16224).
    signature: (value) =>
      hex(value, 128, 1024) ||
      (value.startsWith("01") && hex(value, 10_524)) ||
      (value.startsWith("02") && hex(value, 32_546)),
  };
/** The same releases' "known peers only" preference of a named room, under
 * the room's 64-hex address: a name of the library's own, whatever its
 * value. */
const RETIRED_LOCAL_PATTERN = /^[0-9a-f]{64}-onlyConnectWithKnownPeers$/;

// A page the browser refuses storage to throws on the getter: it holds
// nothing of ours there.
const reachable = (storage: () => Storage): Storage | undefined => {
  try {
    return storage();
  } catch {
    return undefined;
  }
};

/**
 * Remove every row this library keeps in the origin's localStorage and in
 * this tab's sessionStorage. Another tab's sessionStorage is that tab's
 * own: its reload handoff stays until the tab closes.
 */
export function forgetStoredRows(
  local: () => Storage = () => localStorage,
  session: () => Storage = () => sessionStorage,
): void {
  const origin = reachable(local);
  if (origin) {
    for (let i = origin.length - 1; i >= 0; i--) {
      const key = origin.key(i);
      if (key !== null && RETIRED_LOCAL_PATTERN.test(key))
        origin.removeItem(key);
    }
    for (const key of [LOOKUP_DIRECTORY_KEY, INTRODUCTION_OPERATORS_KEY])
      origin.removeItem(key);
    for (const [key, wrote] of Object.entries(RETIRED_LOCAL_ROWS)) {
      const value = origin.getItem(key);
      if (value !== null && (value === "" || wrote(value)))
        origin.removeItem(key);
    }
  }
  const tab = reachable(session);
  if (tab)
    for (const key of [GROUP_HANDOFF_KEY, ...RETIRED_HANDOFF_KEYS])
      tab.removeItem(key);
}
