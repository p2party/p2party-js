import { solveAdmissionWork } from "@p2party/net";
import type { AdmissionChallenge } from "@p2party/net";
import { roomPilot } from "./environment";
import { connectionAttempt } from "./connectionTimeline";
import { BASE64URL } from "@p2party/protocol";
import { randomBytes } from "@p2party/crypto";

/** The hosted introduction service's two stores, from the configured pilot. */
export const hostedStores = (): [string, string] => {
  const { stores } = roomPilot();
  return [stores[0], stores[1]];
};
export const passPattern = /^[A-Za-z0-9_-]{43}$/;
export function checkoutKey() {
  return randomBytes(32).toBase64(BASE64URL);
}
class HostedServiceError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly retryAfter: number,
    readonly code?: string,
    readonly challenge?: AdmissionChallenge,
    readonly retry?: string,
  ) {
    super(message);
  }
}
export function waitForService(delay: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    signal.throwIfAborted();
    const cancel = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", cancel);
      resolve();
    }, delay);
    signal.addEventListener("abort", cancel, { once: true });
  });
}
async function call(
  path: string,
  key: string,
  signal: AbortSignal,
  {
    body,
    waitSeconds,
    retryUnavailable = false,
    origin = hostedStores()[0],
  }: {
    body?: object;
    waitSeconds?: number;
    retryUnavailable?: boolean;
    origin?: string;
  } = {},
) {
  const report = connectionAttempt();
  if (path === "reserve") report.record("reservation");
  const init: RequestInit = {
    method: "POST",
    headers: {
      authorization: "Bearer " + key,
      ...(waitSeconds ? { prefer: "wait=" + waitSeconds } : {}),
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    credentials: "omit",
    referrerPolicy: "no-referrer",
    redirect: "error",
    cache: "no-store",
  };
  // A repeated request uses the identical seat or reservation key and claim.
  // A lost response can therefore recover the original sponsored reservation.
  for (let attempt = 0; ; attempt++) {
    let response: Response | undefined;
    try {
      response = await fetch(origin + "/service/" + path, {
        ...init,
        signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
      });
      if (path === "reserve" || (path === "pending" && !response.ok))
        report.update("reservation", { httpStatus: response.status });
      if (path === "meet" && !response.ok)
        report.record("store-checkin", { httpStatus: response.status });
      if (response.ok) return await response.json();
    } catch (error) {
      signal.throwIfAborted();
      if (error instanceof SyntaxError)
        throw Error(
          "The introduction service returned an unreadable response.",
          { cause: error },
        );
      if (!(
        error instanceof TypeError ||
        (error instanceof Error && error.name === "TimeoutError")
      ))
        throw error;
      response = undefined;
    }
    const retryAfter = Number(response?.headers.get("retry-after")) || 0;
    if (
      retryUnavailable &&
      attempt < 2 &&
      (!response || [408, 500, 502, 503, 504].includes(response.status)) &&
      retryAfter <= 10
    ) {
      await response?.body?.cancel();
      await waitForService(
        Math.max(retryAfter * 1000, 500 * 2 ** attempt),
        signal,
      );
      continue;
    }
    const result = await response?.json().catch(() => undefined);
    throw new HostedServiceError(
      response?.status ?? 0,
      typeof result?.error === "string"
        ? result.error
        : "The introduction service could not be reached. Check your connection and try again.",
      retryAfter,
      typeof result?.code === "string" ? result.code : undefined,
      result?.code === "puzzle_required" ? result : undefined,
      typeof result?.retry === "string" && result.retry.length <= 2048
        ? result.retry
        : undefined,
    );
  }
}
/** Invoked when the visitor opens the operator’s terms. Never send a checkout key. */
export async function offersPaidIntroductions(
  signal: AbortSignal,
): Promise<boolean> {
  const response = await fetch(hostedStores()[0] + "/service/terms", {
    signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
    credentials: "omit",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    redirect: "error",
  });
  if (!response.ok)
    throw Error("The operator’s introduction terms could not be checked.");
  const terms = await response.json();
  if (
    terms?.price !== roomPilot().price ||
    (terms.paidEnabled !== undefined && typeof terms.paidEnabled !== "boolean")
  )
    throw Error("The operator returned different introduction terms.");
  return terms.paidEnabled !== false;
}
export interface PaidRequest {
  type: "p2party.payment-request";
  version: 2;
  chainId: string;
  genesis: string;
  weight: "0x1";
  recipient: { suite: number; commitment: string };
}
function advertisedWait(seconds: unknown): number | undefined {
  if (
    typeof seconds === "number" &&
    Number.isSafeInteger(seconds) &&
    seconds > 0 &&
    seconds <= 6
  )
    return seconds;
  return undefined;
}
export async function waitingSeats(
  key: string,
  signal: AbortSignal,
  origin = hostedStores()[0],
) {
  let waitSeconds: number | undefined;
  for (;;) {
    const result = await call("pending", key, signal, {
      origin,
      waitSeconds,
      retryUnavailable: true,
    });
    if (
      typeof result.host === "string" &&
      passPattern.test(result.host) &&
      typeof result.guest === "string" &&
      passPattern.test(result.guest) &&
      result.host !== result.guest
    )
      return { host: result.host as string, guest: result.guest as string };
    if (result.waiting !== true)
      throw Error("The service returned an invalid reservation.");
    waitSeconds = advertisedWait(result.waitSeconds);
    if (!waitSeconds) await waitForService(1800, signal);
  }
}
export function dailyAllowanceReset(error: unknown) {
  if (
    !(error instanceof HostedServiceError) ||
    error.status !== 429 ||
    (error.code !== "daily_allowance" &&
      error.message !==
        "Today's introduction allowance has been used. Try again after midnight UTC.")
  )
    return;
  if (
    Number.isSafeInteger(error.retryAfter) &&
    error.retryAfter > 0 &&
    error.retryAfter <= 86400
  )
    return Date.now() + error.retryAfter * 1000;
  // Older gateways advertise midnight UTC in the response without Retry-After.
  return new Date(Date.now()).setUTCHours(24, 0, 0, 0);
}
/** Queue only sponsored joins that are waiting for an active seat to expire. */
export async function reserveSponsored(
  key: string,
  signal: AbortSignal,
  onWaiting?: () => void,
  claim?: string,
  split?: { origin: string; role: "primary" | "secondary" },
) {
  return reserveHosted(key, 0, 0, signal, claim, onWaiting, split);
}
export async function reserveHosted(
  key: string,
  price: number,
  maxCharge: number,
  signal: AbortSignal,
  claim?: string,
  onWaiting?: () => void,
  split?: { origin: string; role: "primary" | "secondary" },
) {
  if (
    !passPattern.test(key) ||
    ![0, roomPilot().price].includes(price) ||
    !Number.isSafeInteger(maxCharge) ||
    maxCharge < price
  )
    throw Error("The price exceeds your maximum charge.");
  const terms = {
    price,
    maxCharge,
    ...(claim && { claim }),
    ...(split && { splitRole: split.role }),
  };
  let work: { challenge: string; nonce: string; retry?: string } | undefined;
  let challenges = 0;
  const report = connectionAttempt();
  let result;
  for (;;) {
    try {
      result = await call("reserve", key, signal, {
        origin: split?.origin,
        body: work ? { ...terms, work } : terms,
        retryUnavailable: price === 0,
      });
      break;
    } catch (error) {
      if (price !== 0 || !(error instanceof HostedServiceError)) throw error;
      if (error.status === 428 && error.challenge && ++challenges <= 3) {
        const started = performance.now();
        work = await solveAdmissionWork(error.challenge, { signal });
        report.record("admission-work", {
          durationMs: Math.max(0, Math.round(performance.now() - started)),
        });
        continue;
      }
      if (
        error.status !== 429 ||
        dailyAllowanceReset(error) !== undefined ||
        !(
          error.code === "capacity" ||
          error.retryAfter > 0 ||
          error.message ===
            "All introductions are in use. Try again when a place opens."
        )
      )
        throw error;
      if (error.retry && work) work = { ...work, retry: error.retry };
      onWaiting?.();
      await waitForService(
        Math.min(error.retryAfter || 5, 86400) * 1000,
        signal,
      );
    }
  }
  if (result.price !== price || result.price > maxCharge)
    throw Error("The operator returned different terms.");
  if (
    result.participants &&
    passPattern.test(result.participants.host) &&
    passPattern.test(result.participants.guest) &&
    result.participants.host !== result.participants.guest
  )
    return {
      host: result.participants.host as string,
      guest: result.participants.guest as string,
    };
  const r = result.paymentRequest;
  if (
    price === roomPilot().price &&
    r?.type === "p2party.payment-request" &&
    r.version === 2 &&
    r.chainId === roomPilot().chainId &&
    r.genesis === roomPilot().genesisFileSha256 &&
    r.weight === "0x1" &&
    [1, 2, 3, 4].includes(r.recipient?.suite) &&
    /^0x[0-9a-f]{128}$/.test(r.recipient?.commitment)
  )
    return { paymentRequest: r as PaidRequest };
  throw Error("The operator returned an invalid introduction.");
}
export const openingOccupied = (e: unknown) =>
  e instanceof HostedServiceError &&
  (e.status === 410 ||
    (e.status === 409 &&
      e.message === "This introduction is already claimed."));
export async function groupOpeningStatus(
  key: string,
  signal: AbortSignal,
  wait = true,
  origin = hostedStores()[0],
) {
  let waitSeconds: number | undefined;
  for (;;) {
    const result = await call("group-pending", key, signal, {
      origin,
      waitSeconds,
      retryUnavailable: true,
    });
    if (result.waiting !== true) {
      if (typeof result.available === "boolean")
        return result.available ? "ready" : "closed";
      throw Error("The introduction service returned an invalid opening.");
    }
    if (!wait) return "waiting";
    waitSeconds = advertisedWait(result.waitSeconds);
    if (!waitSeconds) await waitForService(1800, signal);
  }
}
export async function finishGroupOpening(
  key: string,
  claim: string,
  signal: AbortSignal,
  origin = hostedStores()[0],
) {
  await call("group-finish", key, signal, { body: { claim }, origin });
}
async function activate(
  key: string,
  signal: AbortSignal,
  origin: string,
  ticketCount: 1 | 2,
) {
  let result = await call("meet", key, signal, {
    waitSeconds: 6,
    retryUnavailable: true,
    origin,
  });
  while (result.waiting === true) {
    if (!Number.isSafeInteger(result.startBy))
      throw Error("Invalid invitation window.");
    // Older gateways answer immediately. New gateways advertise a bounded
    // wait and wake the request when the other seat activates on any worker.
    const wait = advertisedWait(result.waitSeconds);
    if (!wait) await waitForService(1000, signal);
    result = await call("meet", key, signal, {
      origin,
      waitSeconds: wait,
      retryUnavailable: true,
    });
  }
  if (
    !Number.isSafeInteger(result.endsAt) ||
    !Array.isArray(result.tickets) ||
    result.tickets.length !== ticketCount ||
    !result.tickets.every(
      (t: unknown) => typeof t === "string" && passPattern.test(t),
    ) ||
    new Set(result.tickets).size !== ticketCount
  )
    throw Error("Invalid access pass.");
  const remainingMs = result.remainingMs ?? result.endsAt - Date.now();
  if (!Number.isSafeInteger(remainingMs))
    throw Error("Invalid introduction duration.");
  return {
    remainingMs: Math.max(0, Math.min(remainingMs, roomPilot().seconds * 1000)),
    contactedStore: origin,
    tickets: result.tickets as string[],
  };
}
export async function activateHosted(key: string, signal: AbortSignal) {
  const { remainingMs, tickets, contactedStore } = await activate(
    key,
    signal,
    hostedStores()[0],
    2,
  );
  return {
    remainingMs,
    contactedStores: [contactedStore],
    tickets: [tickets[0], tickets[1]] as [string, string],
  };
}
export async function activateOperator(
  store: string,
  seat: string,
  signal: AbortSignal,
) {
  const { remainingMs, tickets, contactedStore } = await activate(
    seat,
    signal,
    store,
    1,
  );
  return { remainingMs, contactedStore, ticket: tickets[0] };
}
