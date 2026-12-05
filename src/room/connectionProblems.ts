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

export function discoveryProblem(scanned: number, missed: number) {
  return missed > (scanned + missed) / 5 ? "slow" : "missing";
}
