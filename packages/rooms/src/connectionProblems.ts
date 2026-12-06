/**
 * What a room reports to a page, as stable codes and never as wording: why
 * something failed (a ConnectionProblem) and what is happening while a room
 * connects (a RoomStepCode, in a RoomStepReport). The page words each code
 * in its own language and tone; p2party.com keeps its words in its own
 * tables. An internal error's text never reaches a person: problemOf maps
 * any failure to a code.
 */

/** Every failure a room reports, by code. */
export const CONNECTION_PROBLEMS = [
  "missing",
  "slow",
  "direct",
  "relay-busy",
  "relay-unreachable",
  "full",
  "door-absent",
  "door-pin",
  "door-squatted",
  "door-unproven",
  "door-stale",
  "link-too-old",
  "introduction",
  "introduction-ended",
  "link",
  "encryption",
  "unsent",
  "seat-lost",
  "retired",
  "expired",
  "door-suite",
  "failed",
] as const;

export type ConnectionProblem = (typeof CONNECTION_PROBLEMS)[number];

/**
 * What a room reports while it connects, by code:
 * - an introduction's progress: `guest-opened`, `finding`,
 *   `free-introduction`, `free-introduction-retry`, `member-online`,
 *   `confirming`, and the stages of the private introduction itself
 *   (`discovery`, `identity`, `exchange`, `route`, `certificate`,
 *   `handshake`);
 * - an attempt that runs without a relay: `no-relay-free` (the relay is
 *   busy), `no-relay` (none was offered);
 * - why a knock at a door ended: `absent`, `refused`, `busy`, `done`,
 *   `interrupted`.
 */
export const ROOM_STEP_CODES = [
  "guest-opened",
  "finding",
  "free-introduction",
  "free-introduction-retry",
  "member-online",
  "confirming",
  "discovery",
  "identity",
  "exchange",
  "route",
  "certificate",
  "handshake",
  "no-relay-free",
  "no-relay",
  "absent",
  "refused",
  "busy",
  "done",
  "interrupted",
] as const;

export type RoomStepCode = (typeof ROOM_STEP_CODES)[number];

/**
 * One report of a room's progress, for a page to word. Each field is
 * optional: an empty report means the step in progress has ended and there
 * is nothing to show.
 */
export type RoomStepReport = {
  /** What is happening. */
  readonly code?: RoomStepCode;
  /** What went wrong, when something did. */
  readonly problem?: ConnectionProblem;
  /** When the room tries again by itself, in milliseconds since 1970, when
   * it knows (introductions that are `full`). */
  readonly retryAt?: number;
};

export class IntroductionError extends Error {
  constructor(
    readonly problem: ConnectionProblem,
    cause?: unknown,
  ) {
    super(`p2party room: ${problem}`, { cause });
  }
}

/** Nobody holds the door at any instance that ranks for it. */
export class DoorAbsent extends IntroductionError {
  constructor() {
    super("door-absent");
    this.name = "DoorAbsent";
  }
}
/** The door's holder did not confirm the PIN. */
export class DoorPinRefused extends IntroductionError {
  constructor() {
    super("door-pin");
    this.name = "DoorPinRefused";
  }
}
/** Two browsers answer at the door, or the one that answers does not hold
 * the room's certified door key. */
export class DoorSquatted extends IntroductionError {
  constructor(cause?: unknown) {
    super("door-squatted", cause);
    this.name = "DoorSquatted";
  }
}
/** The certified chain did not show the coordinator this browser was sent
 * to as the room's: someone substituted it. */
export class DoorCoordinatorUnproven extends IntroductionError {
  constructor(cause?: unknown) {
    super("door-unproven", cause);
    this.name = "DoorCoordinatorUnproven";
  }
}
/** The room's coordinator is no longer the one this link or this member's
 * stored seat names, and the room could not show, inside the door session,
 * the changes that prove its successor. Nothing was sent to it. */
export class LinkTooOld extends IntroductionError {
  constructor(cause?: unknown) {
    super("link-too-old", cause);
    this.name = "LinkTooOld";
  }
}
/** The head a newcomer was shown has a stale door, or too few of its
 * members signed recently that it is the room's current head. */
export class DoorNotCurrent extends IntroductionError {
  constructor(cause?: unknown) {
    super("door-stale", cause);
    this.name = "DoorNotCurrent";
  }
}

/** The room did not seat this browser: its link to the coordinator ended
 * first (`link`; the cause is why the link closed), the room removed it
 * (`retired`), or the coordinator said it did not admit it, or the wait
 * was for an invitation this room no longer holds (`introduction-ended`). */
export class AdmissionEnded extends IntroductionError {
  constructor(
    problem: "link" | "retired" | "introduction-ended",
    cause?: unknown,
  ) {
    super(problem, cause);
    this.name = "AdmissionEnded";
  }
}

/** Problems another attempt cannot fix: the page shows them and stops. */
const FINAL: ReadonlySet<ConnectionProblem> = new Set([
  "door-pin",
  "door-squatted",
  "door-unproven",
  "door-stale",
  "door-suite",
  "link-too-old",
  "retired",
  "expired",
]);

/** Whether another attempt can help with a problem. */
export const retryHelps = (problem: ConnectionProblem): boolean =>
  !FINAL.has(problem);

/**
 * The code of any failure. An error the room did not raise itself (a
 * browser's, the introduction module's, a programming error) maps to a
 * general code: its own text never reaches a person.
 */
export function problemOf(error: unknown): ConnectionProblem {
  if (error instanceof IntroductionError) return error.problem;
  const name = error instanceof Error ? error.name : "";
  const message = error instanceof Error ? error.message : "";
  if (name === "TimeoutError" || name === "PrototypeRunTimeoutError")
    return "slow";
  if (
    /^(?:Prototype|WebRtcProvider|BlindIntroduction)/u.test(name) ||
    message.startsWith("blindRendezvousPrototype:")
  )
    return "introduction";
  return "failed";
}

export function discoveryProblem(scanned: number, missed: number) {
  return missed > (scanned + missed) / 5 ? "slow" : "missing";
}
