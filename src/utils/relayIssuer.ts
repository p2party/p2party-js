import { RELAY_GRANT_PATH } from "./constants";
import { readAdmissionChallenge, solveAdmissionWork } from "./admissionWork";
import type { TurnCredentials } from "./interfaces";
import { boundedWindowBytes } from "../blindRendezvous/prototype/windowRead";

const MAX_TURN_URLS = 16;
const MAX_TURN_URL_CHARS = 2048;
const MAX_TURN_CREDENTIAL_CHARS = 256;
const MIN_TURN_CREDENTIAL_REMAINING_SECONDS = 30;
const MAX_TURN_CREDENTIAL_LIFETIME_SECONDS = 24 * 60 * 60;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const hasOnlyKeys = (
  value: Record<string, unknown>,
  allowed: readonly string[],
): boolean => {
  const keys = Object.keys(value);
  return (
    keys.length === allowed.length && keys.every((key) => allowed.includes(key))
  );
};

/**
 * Decode the one nested TURN credential object used by room responses.
 *
 * The server controls the relay, but only bounded `turn:`/`turns:` URIs may
 * reach the browser ICE stack. Rejecting the complete object on one malformed
 * field keeps this a closed wire contract rather than a best-effort filter.
 */
export const parseTurnCredentials = (
  value: unknown,
  nowMs: number | null = Date.now(),
): TurnCredentials | null => {
  if (!isRecord(value)) return null;
  if (
    !hasOnlyKeys(value, [
      "urls",
      "username",
      "credential",
      "expiresAtUnixSeconds",
    ])
  )
    return null;
  const nowUnixSeconds = nowMs === null ? null : Math.floor(nowMs / 1_000);
  if (
    !Array.isArray(value.urls) ||
    value.urls.length === 0 ||
    value.urls.length > MAX_TURN_URLS ||
    !value.urls.every(
      (url): url is string =>
        typeof url === "string" &&
        url.length > 0 &&
        url.length <= MAX_TURN_URL_CHARS &&
        /^turns?:[^\s]+$/u.test(url),
    ) ||
    new Set(value.urls).size !== value.urls.length ||
    typeof value.username !== "string" ||
    value.username.length === 0 ||
    value.username.length > MAX_TURN_CREDENTIAL_CHARS ||
    typeof value.credential !== "string" ||
    value.credential.length === 0 ||
    value.credential.length > MAX_TURN_CREDENTIAL_CHARS ||
    typeof value.expiresAtUnixSeconds !== "number" ||
    !Number.isSafeInteger(value.expiresAtUnixSeconds) ||
    (nowUnixSeconds !== null &&
      (value.expiresAtUnixSeconds <
        nowUnixSeconds + MIN_TURN_CREDENTIAL_REMAINING_SECONDS ||
        value.expiresAtUnixSeconds >
          nowUnixSeconds + MAX_TURN_CREDENTIAL_LIFETIME_SECONDS))
  )
    return null;

  const usernameBinding = /^([1-9][0-9]{0,10}):[A-Za-z0-9_-]{22}$/u.exec(
    value.username,
  );
  if (
    usernameBinding === null ||
    Number(usernameBinding[1]) !== value.expiresAtUnixSeconds
  )
    return null;

  return {
    urls: [...value.urls],
    username: value.username,
    credential: value.credential,
    expiresAtUnixSeconds: value.expiresAtUnixSeconds,
  };
};

type Options = { signal?: AbortSignal };
export interface RelayIssuer {
  requestRelay(options?: Options): Promise<TurnCredentials>;
  returnRelay(grant: TurnCredentials, options?: Options): Promise<void>;
}

export class RelayRefusal extends Error {
  constructor(
    readonly code: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(`Relay request refused (${code})`);
    this.name = "RelayRefusal";
  }
}

export function readRelayResult(value: unknown) {
  if (value && typeof value === "object" && "code" in value) {
    const { code, retryAfterSeconds } = value as Record<string, unknown>;
    if (typeof code === "string" && /^[a-z_]{1,32}$/.test(code))
      throw new RelayRefusal(
        code,
        typeof retryAfterSeconds === "number" &&
          Number.isSafeInteger(retryAfterSeconds) &&
          retryAfterSeconds >= 0
          ? retryAfterSeconds
          : undefined,
      );
  }
  return value;
}

export function readRelayGrant(value: unknown): TurnCredentials {
  const result = readRelayResult(value);
  // Expiry belongs to the issuing server's clock; validate the signed username
  // binding without treating a different local wall clock as a refused grant.
  const grant = parseTurnCredentials(result, null);
  if (
    !grant ||
    !/^[A-Za-z0-9+/]{86}==$/.test(grant.credential) ||
    !grant.urls.every((url) =>
      /^turns?:(?:\[[a-f\d:.]+\]|[\w.-]+)(?::\d{1,5})?(?:\?transport=(?:udp|tcp))?$/i.test(
        url,
      ),
    )
  )
    throw new Error("Invalid relay grant");
  return grant;
}

export function readRelayReturn(value: unknown): void {
  const reply = readRelayResult(value);
  if (
    !reply ||
    typeof reply !== "object" ||
    !("returned" in reply) ||
    reply.returned !== true
  )
    throw new Error("Relay return was not confirmed");
}

type RelayFetch = (input: URL, init: RequestInit) => Promise<Response>;
function relayPost(endpoint: URL, fetchImpl: RelayFetch) {
  return async function post(
    bearer: string | undefined,
    payload: object,
    signal?: AbortSignal,
  ) {
    const response = await fetchImpl(endpoint, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      keepalive: "returnUsername" in payload,
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(8000)])
        : AbortSignal.timeout(8000),
      headers: {
        ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
        "content-type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    const temporarilyUnavailable =
      response.status === 408 ||
      response.status === 429 ||
      response.status >= 500;
    let result: unknown;
    try {
      const bytes = await boundedWindowBytes(response, 64 * 1024);
      result = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
    } catch (reason) {
      // A reverse proxy may return HTML during a temporary outage.
      if (temporarilyUnavailable) throw new RelayRefusal("relay_busy");
      throw reason;
    }
    const value = readRelayResult(result);
    if (temporarilyUnavailable) throw new RelayRefusal("relay_busy");
    if (!response.ok)
      throw new Error(`Relay issuer returned HTTP ${response.status}`);
    return value;
  };
}

// Some browsers pause performance.now() during device sleep. Local elapsed
// wall time covers that gap; the monotonic clock covers backward clock changes.
const loadedWall = Date.now(),
  loadedMono = performance.now();
export const relayElapsedMs = () =>
  Math.max(performance.now() - loadedMono, Date.now() - loadedWall);
const returnClock = {
  now: relayElapsedMs,
  wait: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
};

export const HOSTED_RELAY_LIFETIME_MS = 15 * 60 * 1000;

/** Timed against the original issue request, independent of the operator's wall clock. */
export async function retryRelayReturn(
  until: number,
  release: () => Promise<void>,
  clock = returnClock,
): Promise<void> {
  let backoff = 1000;
  while (clock.now() < until) {
    try {
      await release();
      return;
    } catch (reason) {
      const temporary =
        reason instanceof RelayRefusal
          ? reason.code === "relay_busy"
          : reason instanceof TypeError ||
            (reason instanceof Error &&
              ["TimeoutError", "NetworkError"].includes(reason.name));
      if (!temporary) throw reason;
      const advised =
        reason instanceof RelayRefusal
          ? (reason.retryAfterSeconds ?? 0) * 1000
          : 0;
      const delay = Math.max(advised, backoff);
      if (delay >= until - clock.now()) break;
      await clock.wait(delay);
      backoff = Math.min(30000, backoff * 2);
    }
  }
  throw new RelayRefusal("grant_expired");
}

// A return stays with its original HTTPS endpoint and bearer. Its outstanding
// timer survives destruction of the room/PC and carries no room or account ID.
function httpRelayGrants(post: ReturnType<typeof relayPost>) {
  const handles = new WeakMap<
    TurnCredentials,
    {
      username: string;
      credential: string;
      until: number;
      returning?: Promise<void>;
    }
  >();
  async function returnRelay(grant: TurnCredentials, { signal }: Options = {}) {
    const handle = handles.get(grant);
    if (!handle)
      throw new Error("This relay grant belongs to a different issuer");
    const returning = (handle.returning ??= retryRelayReturn(
      handle.until,
      async () => {
        readRelayReturn(
          await post(handle.credential, { returnUsername: handle.username }),
        );
      },
    ));
    // The caller can stop waiting, including when a PC is replaced while a
    // direct return is underway. The same release continues exactly once.
    if (!signal) return await returning;
    void returning.catch(() => {});
    signal.throwIfAborted();
    await new Promise<void>((resolve, reject) => {
      const stop = () => reject(signal.reason);
      signal.addEventListener("abort", stop, { once: true });
      void returning
        .then(resolve, reject)
        .finally(() => signal.removeEventListener("abort", stop));
    });
  }
  function abandon(grant: TurnCredentials) {
    void returnRelay(grant).catch(() => {
      // On permanent refusal, page exit or expiry the operator's hard deadline applies.
    });
  }
  return {
    returnRelay,
    abandon,
    async redeem(
      bearer: string | undefined,
      payload: object,
      signal?: AbortSignal,
    ) {
      signal?.throwIfAborted();
      const until = relayElapsedMs() + HOSTED_RELAY_LIFETIME_MS;
      // The issuing POST can commit even if the caller retires during the request.
      const grant = readRelayGrant(await post(bearer, payload));
      handles.set(grant, {
        username: grant.username,
        credential: grant.credential,
        until,
      });
      if (signal?.aborted) {
        abandon(grant);
        signal.throwIfAborted();
      }
      return grant;
    },
  };
}

/** Obtain and return a grant at the primary store that issued this introduction seat. */
export function createSeatRelayIssuer({
  storeOrigin,
  seat,
  fetchImpl = globalThis.fetch,
}: {
  storeOrigin: string;
  seat: string;
  fetchImpl?: (input: URL, init: RequestInit) => Promise<Response>;
}): RelayIssuer {
  const issuer = new URL(storeOrigin);
  const isLoopback =
    issuer.hostname === "localhost" ||
    issuer.hostname === "[::1]" ||
    /^127\.\d+\.\d+\.\d+$/.test(issuer.hostname);
  if (
    (issuer.protocol !== "https:" &&
      !(issuer.protocol === "http:" && isLoopback)) ||
    issuer.username ||
    issuer.password ||
    issuer.pathname !== "/" ||
    issuer.search ||
    issuer.hash ||
    !/^[A-Za-z0-9_-]{43}$/.test(seat)
  )
    throw new Error("Invalid introduction seat or store origin");
  const endpoint = new URL(RELAY_GRANT_PATH, issuer);
  const post = relayPost(endpoint, fetchImpl);
  const grants = httpRelayGrants(post);
  return {
    async requestRelay({ signal } = {}) {
      const challenge = readAdmissionChallenge(await post(seat, {}, signal));
      const work = await solveAdmissionWork(challenge, { signal });
      return grants.redeem(seat, work, signal);
    },
    returnRelay: grants.returnRelay,
  };
}

/** Authenticated HTTP relay at the live signaling operator's signed origin.
 * Account material is sent only after that exact origin advertised the role. */
export function createAccountRelayIssuer({
  origin,
  account,
  sign,
  current,
  directory,
  fetchImpl = globalThis.fetch,
}: {
  origin: string;
  account: string;
  sign: (message: Uint8Array<ArrayBuffer>) => Promise<string>;
  current: () => boolean;
  directory: (
    origin: string,
    signal?: AbortSignal,
  ) => Promise<
    | {
        origin: string;
        roles: {
          relay?: { url: string; urls: string[]; grants: readonly string[] };
        };
      }
    | undefined
  >;
  fetchImpl?: RelayFetch;
}): RelayIssuer {
  const chosen = new URL(origin);
  if (chosen.protocol !== "https:" || chosen.origin !== origin)
    throw new Error(
      "Relay requires the signaling operator's exact HTTPS origin",
    );
  const endpoint = new URL(RELAY_GRANT_PATH, chosen);
  const post = relayPost(endpoint, fetchImpl);
  const grants = httpRelayGrants(post);
  function requireCurrent() {
    if (!current()) throw new Error("Relay signaling account changed");
  }
  return {
    async requestRelay({ signal } = {}) {
      signal?.throwIfAborted();
      requireCurrent();
      const entry = await directory(origin, signal);
      const role = entry?.roles.relay;
      if (
        entry?.origin !== origin ||
        role?.url !== endpoint.href ||
        !role.grants.includes("account")
      )
        throw new Error("The signaling operator has no signed account relay");
      requireCurrent();
      const challenge = readAdmissionChallenge(
        await post(undefined, { account }, signal),
      );
      const work = await solveAdmissionWork(challenge, { signal });
      requireCurrent();
      const signed = new TextEncoder().encode(
        [
          "p2party/relay/account-grant/v1",
          origin,
          account,
          work.challenge,
          work.nonce,
        ].join("\0"),
      );
      const signature = await sign(signed);
      requireCurrent();
      const grant = await grants.redeem(
        undefined,
        { account, ...work, signature },
        signal,
      );
      if (!current() || !grant.urls.every((url) => role.urls.includes(url))) {
        // The reservation exists even when policy changed while it was issued.
        grants.abandon(grant);
        throw new Error("Relay account or advertised TURN endpoints changed");
      }
      return grant;
    },
    returnRelay: grants.returnRelay,
  };
}
