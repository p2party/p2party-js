import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_HKDF_SHA512,
  KEM_DHKEM_X25519_HKDF_SHA256,
} from "hpke";
import { KeyConfig, OHTTPClient, OHTTPServer } from "ohttp-ts";
import { Token, TOKEN_TYPES, publicVerif } from "@cloudflare/privacypass-ts";
import {
  bytesEqual,
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
} from "@p2party/crypto";
import { readBoundedBody } from "@p2party/net";
import { cryptoModule } from "./codec";
import { SWARM_PATH, checkOrigin, decode, encode, random, utf8 } from "./wire";
import { direct, type Transport } from "./client";

const suite = new CipherSuite(
  KEM_DHKEM_X25519_HKDF_SHA256,
  KDF_HKDF_SHA512,
  AEAD_AES_256_GCM,
);
export const ROUTE_MAX = 2 * 1024 * 1024 + 64 * 1024;
const config = { padding: 4096, maxMessageSize: ROUTE_MAX };
interface Gateway {
  decapsulateRequest(request: Request): Promise<{
    request: Request;
    context: { encapsulateResponse(response: Response): Promise<Response> };
  }>;
}
export async function openGateway(
  seed: Uint8Array,
): Promise<{ key: string; gateway: Gateway }> {
  const keys = await KeyConfig.derive(suite, seed, 1);
  return {
    key: encode(KeyConfig.serialize(keys)),
    gateway: new OHTTPServer([keys], config),
  };
}
export interface RouteHop {
  gateway: string;
  key: string;
}
export interface Forwarder {
  origin: string;
  admission: string;
  alias: string;
}
export interface Route {
  forwarder: Forwarder;
  hops: RouteHop[];
}
interface Grant {
  token: string;
  expires: number;
}
export function privateTransport(
  routes: Route[],
  fetchOuter: Transport = direct,
) {
  if (!routes.length) throw Error("Choose at least one private route");
  const paths = routes.map(({ forwarder, hops }) => {
    checkOrigin(forwarder.origin);
    if (
      !/^[a-z0-9-]{1,48}$/.test(forwarder.alias) ||
      !hops.length ||
      hops.length > 3 ||
      new Set([forwarder.origin, ...hops.map((h) => checkOrigin(h.gateway))])
        .size !==
        hops.length + 1
    )
      throw Error("Choose distinct route operators");
    const clients = hops.map(
      (h) => new OHTTPClient(suite, KeyConfig.parse(decode(h.key)), config),
    );
    let grant: Promise<Grant> | undefined;
    function acquire(): Promise<Grant> {
      // Install the promise before yielding so concurrent pieces share one grant.
      if (!grant) {
        grant = (async () => {
          const result = await fetchOuter(
            new Request(forwarder.origin + SWARM_PATH + "/grant", {
              method: "POST",
              headers: { authorization: "Bearer " + forwarder.admission },
              signal: AbortSignal.timeout(15000),
            }),
          );
          if (!result.ok) throw Error("Relay grant unavailable");
          const value: Grant = JSON.parse(
            new TextDecoder().decode(await readBoundedBody(result, 1024)),
          );
          decode(value.token, 32);
          if (
            !Number.isSafeInteger(value.expires) ||
            value.expires <= Date.now() + 750
          )
            throw Error("Invalid relay lease");
          return value;
        })().catch((e) => {
          grant = undefined;
          throw e;
        });
      }
      const pending = grant;
      return pending.then((current) => {
        if (current.expires > Date.now() + 750) return current;
        if (grant === pending) grant = undefined;
        return acquire();
      });
    }
    return async (original: Request) => {
      let request = original.clone();
      const unwrap = [];
      for (let i = clients.length - 1; i >= 0; i--) {
        const encoded = await clients[i].encapsulateRequest(request);
        unwrap.unshift(encoded.context);
        request = new Request(hops[i].gateway + SWARM_PATH + "/gateway", {
          ...encoded.init,
          signal: original.signal,
        });
      }
      const payload = await request.arrayBuffer();
      for (let attempt = 0; attempt < 2; attempt++) {
        const held = await acquire();
        const raw = await fetchOuter(
          new Request(
            forwarder.origin + SWARM_PATH + "/forward/" + forwarder.alias,
            {
              method: "POST",
              headers: {
                authorization: "Bearer " + held.token,
                "content-type": "message/ohttp-req",
              },
              body: payload,
              signal: original.signal,
            },
          ),
        );
        if (raw.status === 402 || raw.status === 401) {
          if ((await grant)?.token === held.token) grant = undefined;
          await raw.body?.cancel();
          continue;
        }
        if (!raw.ok) {
          await raw.body?.cancel();
          throw Error("Relay path unavailable");
        }
        let result = raw;
        for (const ctx of unwrap)
          result = await ctx.decapsulateResponse(result);
        return result;
      }
      throw Error("Relay capacity exhausted");
    };
  });
  let preferred = 0;
  const routeRequest: Transport = async (req) => {
    let last: unknown;
    const start = preferred;
    for (let n = 0; n < paths.length; n++) {
      const i = (start + n) % paths.length;
      try {
        const response = await paths[i](req);
        preferred = i;
        return response;
      } catch (e) {
        req.signal.throwIfAborted();
        last = e;
        // A non-idempotent request may already have reached its destination.
        if (!["GET", "HEAD", "PUT", "DELETE"].includes(req.method)) break;
      }
    }
    throw last;
  };
  let active = 0,
    lastPayload = performance.now();
  const send: Transport = async (req) => {
    const movesPieces = new URL(req.url).pathname.startsWith(
      SWARM_PATH + "/piece/",
    );
    if (movesPieces) active++;
    try {
      return await routeRequest(req);
    } finally {
      if (movesPieces) {
        active--;
        lastPayload = performance.now();
      }
    }
  };
  return Object.assign(send, {
    idleFor: (ms: number) =>
      active === 0 && performance.now() - lastPayload >= ms,
  });
}
const mode = publicVerif.BlindRSAMode.PSS;
const sha256 = async (data: Uint8Array) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(data)));
export const ticketEpoch = () => Math.floor(Date.now() / 86400000);
export interface TicketPolicy {
  issuer: string;
  origin: string;
  key: string;
}
async function challenge(policy: TicketPolicy, epoch: number) {
  const origin = new publicVerif.Origin(mode, [checkOrigin(policy.origin)]);
  return origin.createTokenChallenge(
    new URL(checkOrigin(policy.issuer)).host,
    await sha256(utf8.encode("p2party/mailbox/1/" + epoch)),
  );
}
export async function mintTicket(
  policy: TicketPolicy,
  admission: string,
  send: Transport = direct,
  signal?: AbortSignal,
) {
  const client = new publicVerif.Client(mode);
  const blind = await client.createTokenRequest(
    await challenge(policy, ticketEpoch()),
    decode(policy.key),
  );
  const result = await send(
    new Request(checkOrigin(policy.issuer) + SWARM_PATH + "/issue", {
      method: "POST",
      headers: { authorization: "Bearer " + admission },
      body: Uint8Array.from(blind.serialize()),
      signal,
    }),
  );
  if (!result.ok) throw Error("Introduction ticket unavailable");
  return encode(
    (
      await client.finalize(
        client.deserializeTokenResponse(await readBoundedBody(result, 1024)),
      )
    ).serialize(),
  );
}
export async function issuerFromKeys(name: string, keys: CryptoKeyPair) {
  const issuer = new publicVerif.Issuer(
    mode,
    new URL(name).host,
    keys.privateKey,
    keys.publicKey,
  );
  return {
    key: encode(await publicVerif.getPublicKeyBytes(keys.publicKey)),
    issue: async (bytes: Uint8Array) =>
      Uint8Array.from(
        (
          await issuer.issue(
            publicVerif.TokenRequest.deserialize(TOKEN_TYPES.BLIND_RSA, bytes),
          )
        ).serialize(),
      ),
  };
}
export const generateIssuer = () =>
  publicVerif.Issuer.generateKey(mode, {
    modulusLength: 2048,
    publicExponent: Uint8Array.of(1, 0, 1),
  });
export async function ticketVerifier(policy: TicketPolicy) {
  const encoded = decode(policy.key),
    spki = publicVerif.convertRSASSAPSSToEnc(encoded);
  const key = await crypto.subtle.importKey(
    "spki",
    Uint8Array.from(spki),
    { name: "RSA-PSS", hash: "SHA-384" },
    false,
    ["verify"],
  );
  const kid = await sha256(encoded),
    origin = new publicVerif.Origin(mode, [policy.origin]);
  return async (tokenString: string) => {
    const wire = decode(tokenString),
      token = Token.deserialize(TOKEN_TYPES.BLIND_RSA, wire);
    const expected = await sha256(
      (await challenge(policy, ticketEpoch())).serialize(),
    );
    if (
      !bytesEqual(token.serialize(), wire) ||
      !bytesEqual(token.authInput.challengeDigest, expected) ||
      !bytesEqual(token.authInput.tokenKeyId, kid) ||
      !(await origin.verify(token, key))
    )
      throw Error("Invalid introduction ticket");
    return encode(token.authInput.nonce);
  };
}
const MESSAGE = 32768;
export async function sealIntroduction(
  key: string,
  mailbox: string,
  value: unknown,
) {
  const payload = utf8.encode(JSON.stringify(value));
  if (payload.length > MESSAGE - 2) throw Error("Introduction too large");
  const padded = random(MESSAGE),
    nonce = random(24);
  new DataView(padded.buffer).setUint16(0, payload.length);
  padded.set(payload, 2);
  const sealed = xchacha20Poly1305Seal(
    await cryptoModule(),
    decode(key, 32),
    nonce,
    padded,
    utf8.encode(mailbox),
  );
  const output = new Uint8Array(24 + sealed.length);
  output.set(nonce);
  output.set(sealed, 24);
  return output;
}
export async function openIntroduction(
  key: string,
  mailbox: string,
  wire: Uint8Array,
) {
  if (wire.length !== MESSAGE + 40) throw Error("Invalid introduction");
  const data = xchacha20Poly1305Open(
    await cryptoModule(),
    decode(key, 32),
    wire.subarray(0, 24),
    wire.subarray(24),
    utf8.encode(mailbox),
  );
  if (!data) throw Error("Invalid introduction");
  return JSON.parse(
    new TextDecoder().decode(
      data.subarray(
        2,
        2 + new DataView(data.buffer, data.byteOffset).getUint16(0),
      ),
    ),
  );
}
/** One optional control exchange reserves BOTH padded bodies and their encapsulation overhead. */
export function idleCover(
  send: Transport,
  origin: string,
  budget: number,
  onSpend: (bytes: number) => void,
  intervalMs = 60000,
  hops = 1,
) {
  if (
    !Number.isSafeInteger(budget) ||
    budget < 0 ||
    !Number.isSafeInteger(intervalMs) ||
    intervalMs < 100 ||
    ![1, 2, 3].includes(hops)
  )
    throw Error("Invalid cover settings");
  let spent = 0,
    busy = false;
  // Include one grant refresh and one refused forward before the accepted exchange.
  const maxBytes = 3 * (hops * 4096 + 512) + 4096;
  const idle = (send as Partial<ReturnType<typeof privateTransport>>).idleFor;
  const controller = new AbortController();
  const timer = setInterval(async () => {
    if (
      busy ||
      !idle ||
      !idle(intervalMs) ||
      spent + maxBytes > budget ||
      controller.signal.aborted
    )
      return;
    busy = true;
    spent += maxBytes;
    onSpend(spent);
    try {
      const response = await send(
        new Request(checkOrigin(origin) + SWARM_PATH + "/cover", {
          method: "POST",
          body: random(32),
          signal: controller.signal,
        }),
      );
      await response.body?.cancel();
    } catch {
      // Failed cover attempts have already consumed their reservation.
    } finally {
      busy = false;
    }
  }, intervalMs);
  return () => {
    clearInterval(timer);
    controller.abort();
  };
}
