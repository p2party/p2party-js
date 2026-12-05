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
  "door-absent": "Nobody holding this door is online. This page keeps trying.",
  "door-pin": "The PIN did not match. Check the room's words and PIN.",
  "door-squatted":
    "Another browser answers at this room's door. It may not be the room you expect.",
  "door-unproven":
    "The room behind this door could not prove who admits its members. You were not added to it.",
  "door-stale":
    "The room did not confirm that this door is current. Ask for its new words.",
  "link-too-old": "This link is too old for this room. Ask for a new link.",
} as const;

export type ConnectionProblem = keyof typeof connectionProblemWords;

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

export function discoveryProblem(scanned: number, missed: number) {
  return missed > (scanned + missed) / 5 ? "slow" : "missing";
}
