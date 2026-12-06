/**
 * Where this library keeps things in a browser, by name. The modules that
 * write them take their names from here, and the main entry's `purge()`
 * removes every one. The account identity's database is `dbName` of
 * `src/db/src/getDB.ts`. It lives here because `p2party/room` ships one module
 * per file of `src/room` and may import nothing else but the session.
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

/** localStorage: the lookup servers a page was given (roomLookup). */
export const LOOKUP_DIRECTORY_KEY = "p2party.lookup-directory.v1";

/** localStorage: the introduction operators a page chose. */
export const INTRODUCTION_OPERATORS_KEY = "p2party.introduction-operators.v1";

/** sessionStorage: where a page keeps its rooms across a reload. */
export const GROUP_HANDOFF_KEY = "p2party.groupReload.v4";

/** sessionStorage: where earlier releases kept a reload's handoff. */
export const RETIRED_HANDOFF_KEYS = [
  "p2party.groupReload.v1",
  "p2party.groupReload.v2",
  "p2party.groupReload.v3",
  "p2party.roomReload.v1",
] as const;

/**
 * localStorage rows of releases before 0.24.0-room.7: the signaling
 * identity and its challenge (`secretKey` is the plaintext account key of
 * releases before July 2026), and a named room's "known peers only"
 * preference under its 64-hex address.
 */
const RETIRED_LOCAL_KEYS = [
  "publicKey",
  "secretKey",
  "peerId",
  "challengeId",
  "challenge",
  "signature",
] as const;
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
    for (const key of [
      LOOKUP_DIRECTORY_KEY,
      INTRODUCTION_OPERATORS_KEY,
      ...RETIRED_LOCAL_KEYS,
    ])
      origin.removeItem(key);
  }
  const tab = reachable(session);
  if (tab)
    for (const key of [GROUP_HANDOFF_KEY, ...RETIRED_HANDOFF_KEYS])
      tab.removeItem(key);
}
