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

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
/** Those releases' `isHexadecimal` (an optional 0x or 0h, either case) at
 * the length their guard required. */
const guardedHex = (value: string, length: number) =>
  value.length === length && /^(?:0[xh])?[0-9a-f]+$/iu.test(value);
/** A post-quantum signing proof: suite byte, public key and signature, in
 * lower-case hex (ML-DSA-65: 1 + 1952 + 3309 bytes; SLH-DSA-SHA2-192s:
 * 1 + 48 + 16224). */
const proofHex = (value: string) =>
  ((value.startsWith("01") && value.length === 10_524) ||
    (value.startsWith("02") && value.length === 32_546)) &&
  /^[0-9a-f]+$/u.test(value);

/**
 * localStorage rows of releases before 0.24.0-room.7, under generic names an
 * application may use too: the signaling identity and its challenge
 * (`secretKey` is the plaintext account key of releases before July 2026).
 * A row is ours, and the purge removes it, only when its value has a form
 * one of those releases wrote: "" (every release's identity reset) or the
 * form below. An application's own row under the same name stays.
 *
 * The forms are read from the writers' guards (`src/reducers/keyPairSlice.ts`
 * and `src/middleware/keyPairListenerMiddleware.ts`) of every release from
 * 0.2.9, the first with Ed25519 keys (October 2024), to 0.24.0-room.6: the
 * tags v0.14.10 to v0.23.0 (`git show v0.23.0:src/middleware/keyPairListenerMiddleware.ts`),
 * the commits of 0.2.9 to 0.14.9, and 0.24.0-room.0 to room.6, which wrote
 * what 0.23.0 did. Releases before 0.2.9 kept RSA keys in PEM, a form
 * common enough that a row holding one is left alone. The forms are
 * written out here rather than taken from today's validators: they
 * describe what was written then.
 */
const RETIRED_LOCAL_ROWS: Readonly<Record<string, (value: string) => boolean>> =
  {
    // Ed25519 (32 bytes) to 0.23.0; from 0.18.0 also a post-quantum signing
    // identity, suite byte 01 or 02 and a fingerprint of 32 bytes (0.18.x)
    // or 64 (0.19.0 on).
    publicKey: (value) =>
      /^(?:0[12])?[0-9a-f]{64}$|^0[12][0-9a-f]{128}$/u.test(value),
    // The plaintext Ed25519 secret key of 0.2.9 to 0.9.2 (64 bytes).
    secretKey: (value) => /^[0-9a-f]{128}$/u.test(value),
    peerId: (value) => UUID.test(value),
    challengeId: (value) => UUID.test(value),
    challenge: (value) => guardedHex(value, 64),
    // Ed25519 (64 bytes); from 0.18.0 also a post-quantum proof.
    signature: (value) => guardedHex(value, 128) || proofHex(value),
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
