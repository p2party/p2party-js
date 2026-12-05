import type { OperatorService } from "./introductionOperators";

/** The server a browser uses until Settings names another. */
export const DEFAULT_SIGNALING_URL = "wss://signaling.p2party.com/ws";

export type BlindService =
  | OperatorService
  | { kind: "custom"; origins: [string, string]; windowMs: number }
  | { kind: "reserved"; host: string; guest: string };

export type PrivateOptions = {
  discovery: "blind" | "exchange";
  directOnly: true;
  recovery: "peers" | "blind";
  lookup: boolean;
  inviterOnly: boolean;
  service?: BlindService;
};

export function roomIceConfig(urls: string[]): RTCConfiguration {
  return { iceServers: urls.length ? [{ urls }] : [] };
}

export function operatorOrigin(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 512 || !URL.canParse(value))
    return false;
  const parsed = new URL(value);
  return parsed.protocol === "https:" && parsed.origin === value;
}
export function operatorName(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 128 &&
    value.trim() === value &&
    !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)
  );
}
