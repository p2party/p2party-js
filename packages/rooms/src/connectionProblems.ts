/**
 * Every failure a room shows a person, as a stable code with plain wording.
 * This is the one place such wording lives: the room hands a page these
 * sentences and their codes, never the text of an internal error. The
 * wording says what a person sees and can do, never the mechanism: no
 * phrase names a door, a coordinator, an operator, STUN or TURN.
 */
export const connectionProblemWords = {
  missing:
    "We couldn't find the other person. Check that they have the invitation open, then try again.",
  slow: "This connection is too slow for a private introduction. Try another network.",
  direct:
    "Your two networks won't let these browsers connect directly. Try again with one of you on another network.",
  "relay-busy":
    "Your two networks won't let these browsers connect directly, and the relay is busy. Try again in a minute, or with one of you on another network (for example Wi-Fi instead of mobile data).",
  "relay-unreachable":
    "This network blocks the connection entirely. Try another network.",
  full: "Private introductions are full right now.",
  "door-absent":
    "Nobody who can let you in is online now. This page keeps trying.",
  "door-pin": "The PIN did not match. Check the room's words and PIN.",
  "door-squatted":
    "Someone else is using these words or this link right now. It may not be the room you expect.",
  "door-unproven":
    "The room you reached could not prove who admits its members. You were not added to it.",
  "door-stale":
    "The words for this room changed, or this link is out of date. Ask a member for new ones.",
  "link-too-old": "This link is too old for this room. Ask for a new link.",
  introduction:
    "The introduction service could not be reached. This page keeps trying.",
  "introduction-ended":
    "The introduction stopped before the guest joined. The same invitation is still open.",
  link: "The connection to the room dropped. This page is reconnecting.",
  encryption:
    "This browser could not start the room's encryption. It keeps trying.",
  unsent: "A queued message could not be sent yet. This page keeps trying.",
  "seat-lost":
    "The room couldn't restore your place. Ask a member for a new invitation.",
  retired: "This tab's membership was retired.",
  expired: "This invitation expired. Ask for a new one.",
  "door-suite":
    "This room uses a method this version does not know. Update, then join again.",
  failed: "Something went wrong while connecting. Try again.",
} as const;

export type ConnectionProblem = keyof typeof connectionProblemWords;

/** What a page may show while a room connects, in the same plain words:
 * the steps the room reports (`onStep`), and why a way in ended. */
export const roomStepWords = {
  "guest-opened": "A guest opened the link. Setting up the introduction…",
  finding: "Finding the room’s current host…",
  "free-introduction": "Waiting for a free introduction…",
  "free-introduction-retry":
    "Waiting for a free introduction. This tab will try again automatically…",
  "member-online": "Waiting for a member to come online…",
  confirming: "Secure connection ready. The room is confirming you…",
  "no-relay-free":
    "No relay is free right now. This attempt connects directly.",
  "no-relay": "No relay was offered. This attempt connects directly.",
  absent: "Nobody who can let you in is online now.",
  refused: "The PIN did not match.",
  busy: "The room is busy. Try again shortly.",
  done: "The way into the room closed.",
  interrupted: "The way into the room was interrupted.",
} as const;

export class IntroductionError extends Error {
  constructor(
    readonly problem: ConnectionProblem,
    cause?: unknown,
  ) {
    super(connectionProblemWords[problem], { cause });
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
/**
 * The code of any failure, for a page to show with
 * {@link connectionProblemWords}. An error the room did not word itself (a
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
/** What a page shows for a failure, and whether trying again can help. */
export function describeProblem(error: unknown) {
  const problem = problemOf(error);
  return {
    problem,
    message: connectionProblemWords[problem],
    retry: !FINAL.has(problem),
  };
}

export function discoveryProblem(scanned: number, missed: number) {
  return missed > (scanned + missed) / 5 ? "slow" : "missing";
}
