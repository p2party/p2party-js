export const ROLLING_VERSION = 5;
// This bounds one text allocation on a participant's device. Membership and
// certificate history travel as a stream of individually checked records.
export const ROLLING_TEXT_BYTES = 256 * 1024;

export const isRollingDigest = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{128}$/.test(value);
