import { RELAY_GRANT_PATH } from "./constants";
import { readAdmissionChallenge, solveAdmissionWork } from "./admissionWork";
import { parseTurnCredentials } from "./signalingAuth";
import type { TurnCredentials } from "./interfaces";
import { boundedWindowBytes } from "../blindRendezvous/prototype/windowRead";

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
  const issued = new WeakMap<
    TurnCredentials,
    { username: string; credential: string }
  >();
  async function post(bearer: string, payload: object, signal?: AbortSignal) {
    const response = await fetchImpl(endpoint, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(8000)])
        : AbortSignal.timeout(8000),
      headers: {
        authorization: `Bearer ${bearer}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    const bytes = await boundedWindowBytes(response, 64 * 1024);
    const value = readRelayResult(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)),
    );
    if (!response.ok)
      throw new Error(`Relay issuer returned HTTP ${response.status}`);
    return value;
  }
  return {
    async requestRelay({ signal } = {}) {
      const challenge = readAdmissionChallenge(await post(seat, {}, signal));
      const work = await solveAdmissionWork(challenge, { signal });
      const grant = readRelayGrant(await post(seat, work, signal));
      issued.set(grant, {
        username: grant.username,
        credential: grant.credential,
      });
      return grant;
    },
    async returnRelay(grant, { signal } = {}) {
      const local = issued.get(grant);
      if (!local)
        throw new Error("This relay grant belongs to a different issuer");
      readRelayReturn(
        await post(
          local.credential,
          { returnUsername: local.username },
          signal,
        ),
      );
    },
  };
}
