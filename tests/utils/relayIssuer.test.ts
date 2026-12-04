import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { solveAdmissionWork } from "../../src/utils/admissionWork";
import {
  createSeatRelayIssuer,
  createAccountRelayIssuer,
  RelayRefusal,
  retryRelayReturn,
} from "../../src/utils/relayIssuer";

const puzzle = {
  challenge: "p2party admission SHA-512 vector 1",
  difficulty: 12,
  expiresAt: 1,
};
const grant = {
  urls: [
    "turn:localhost:5348?transport=udp",
    "turns:localhost:5443?transport=tcp",
  ],
  username: "1900000000:" + "b".repeat(22),
  credential: "a".repeat(86) + "==",
  expiresAtUnixSeconds: 1900000000,
};
const seat = "a".repeat(43);
const storeOrigin = "http://127.0.0.1:5349";
describe("relay admission", () => {
  test("cancelling while a grant is being issued retires the reservation before rejecting", async () => {
    const abort = new AbortController();
    const requests: string[] = [];
    const issuer = createSeatRelayIssuer({
      storeOrigin,
      seat,
      fetchImpl: async (_, init) => {
        const body = JSON.parse(String(init.body));
        if (body.returnUsername) {
          expect(init.keepalive).toBe(true);
          expect(init.signal?.aborted).toBe(false);
          requests.push("return");
          return Response.json({ returned: true });
        }
        if (body.challenge) {
          requests.push("issue");
          abort.abort();
          expect(init.signal?.aborted).toBe(false);
          return Response.json(grant);
        }
        requests.push("challenge");
        return Response.json({ ...puzzle, difficulty: 1 });
      },
    });
    await expect(
      issuer.requestRelay({ signal: abort.signal }),
    ).rejects.toThrow();
    expect(requests).toEqual(["challenge", "issue", "return"]);
  });
  test("a replaced connection can stop waiting during a failed grant return; one retry uses the original issuer and capability", async () => {
    const currentPC = new AbortController();
    const seen: { url: string; bearer: string | null; name: string }[] = [];
    let challenges = 0,
      admissions = 0;
    const accepted = Promise.withResolvers<void>();
    const issuer = createSeatRelayIssuer({
      storeOrigin,
      seat,
      fetchImpl: async (url, options) => {
        const body = JSON.parse(String(options.body));
        if (body.returnUsername) {
          expect(options.keepalive).toBe(true);
          expect(options.redirect).toBe("error");
          seen.push({
            url: url.href,
            bearer: new Headers(options.headers).get("authorization"),
            name: body.returnUsername,
          });
          if (seen.length === 1) {
            currentPC.abort();
            return Response.json({ code: "relay_busy" }, { status: 503 });
          }
          accepted.resolve();
          return Response.json({ returned: true });
        }
        if (body.nonce) {
          admissions++;
          return Response.json(grant);
        }
        challenges++;
        return Response.json({ ...puzzle, difficulty: 1 });
      },
    });
    const handle = await issuer.requestRelay();
    const old = issuer.returnRelay(handle, { signal: currentPC.signal });
    await expect(old).rejects.toThrow();
    const same = issuer.returnRelay(handle);
    // A caller can retain or mutate its public RTC configuration.
    handle.username = "other-credential";
    handle.credential = "other-password";
    const impostor = createSeatRelayIssuer({
      storeOrigin: "https://another.operator.test",
      seat,
      fetchImpl: async () => {
        throw Error("wrong origin contacted");
      },
    });
    await expect(impostor.returnRelay(handle)).rejects.toThrow(
      "different issuer",
    );
    await Promise.all([accepted.promise, same]);
    await issuer.returnRelay(handle);
    expect(challenges).toBe(1);
    expect(admissions).toBe(1);
    expect(seen).toEqual(
      Array(2).fill({
        url: storeOrigin + "/service/relay-grant",
        bearer: "Bearer " + grant.credential,
        name: grant.username,
      }),
    );
  });

  test("a transient return respects operator backoff and the original deadline, permanent refusals do not retry", async () => {
    let time = 0;
    const waits: number[] = [];
    const clock = {
      now: () => time,
      wait: async (ms: number) => {
        waits.push(ms);
        time += ms;
      },
    };
    let attempt = 0;
    await expect(
      retryRelayReturn(
        84000,
        async () => {
          if (++attempt === 1) throw new RelayRefusal("relay_busy", 30);
          throw new TypeError("network unavailable");
        },
        clock,
      ),
    ).rejects.toThrow("grant_expired");
    expect(waits).toEqual([30000, 2000, 4000, 8000, 16000]);
    const prior = attempt;
    await expect(
      retryRelayReturn(
        84000,
        async () => {
          attempt++;
          throw new RelayRefusal("invalid_grant");
        },
        clock,
      ),
    ).rejects.toThrow("invalid_grant");
    expect(attempt).toBe(prior + 1);
    await expect(
      retryRelayReturn(
        time,
        async () => {
          throw Error("must not send");
        },
        clock,
      ),
    ).rejects.toThrow("grant_expired");
  });

  test("finds the server's SHA-512/v2 known answer, independent of the client's wall clock", async () => {
    expect(await solveAdmissionWork(puzzle)).toEqual({
      challenge: puzzle.challenge,
      nonce: "0000000000000114",
    });
    await expect(
      solveAdmissionWork({ ...puzzle, difficulty: 25 }),
    ).rejects.toThrow("Invalid admission");
    await expect(
      solveAdmissionWork(puzzle, { signal: AbortSignal.abort() }),
    ).rejects.toThrow();
  });
  test("redeems on the seat issuer and returns with only the grant password", async () => {
    const calls: { auth: string | null; body: Record<string, string> }[] = [];
    const issuer = createSeatRelayIssuer({
      storeOrigin,
      seat,
      fetchImpl: async (input, init) => {
        expect(String(input)).toBe(storeOrigin + "/service/relay-grant");
        expect(init?.redirect).toBe("error");
        expect(init?.credentials).toBe("omit");
        const body = JSON.parse(String(init?.body));
        calls.push({
          auth: new Headers(init?.headers).get("authorization"),
          body,
        });
        if (!Object.keys(body).length) return Response.json(puzzle);
        if (body.returnUsername) return Response.json({ returned: true });
        const digest = createHash("sha512")
          .update("p2party/admission/work/v2\0")
          .update(createHash("sha512").update(body.challenge).digest())
          .update(Buffer.from(body.nonce, "hex"))
          .digest();
        expect(digest.readUInt16BE() >>> 4).toBe(0);
        return Response.json(grant);
      },
    });
    const result = await issuer.requestRelay();
    expect(result).toEqual(grant);
    await expect(issuer.returnRelay({ ...result })).rejects.toThrow(
      "different issuer",
    );
    await issuer.returnRelay(result);
    expect(calls.map((c) => c.auth)).toEqual([
      `Bearer ${seat}`,
      `Bearer ${seat}`,
      `Bearer ${grant.credential}`,
    ]);
    expect(calls[2].body).toEqual({ returnUsername: grant.username });
  });
  test("returns an explicit capacity refusal before solving or retrying", async () => {
    const issuer = createSeatRelayIssuer({
      storeOrigin,
      seat,
      fetchImpl: async () =>
        Response.json(
          { code: "relay_busy", retryAfterSeconds: 90 },
          { status: 503 },
        ),
    });
    try {
      await issuer.requestRelay();
      throw Error("expected refusal");
    } catch (error) {
      expect(error).toBeInstanceOf(RelayRefusal);
      expect((error as RelayRefusal).retryAfterSeconds).toBe(90);
    }
    expect(() =>
      createSeatRelayIssuer({ storeOrigin: "http://example.test", seat }),
    ).toThrow();
  });
});

describe("same-operator signed HTTP account issuer", () => {
  const origin = "https://named.operator.test";
  const account = "a".repeat(64);
  const role = {
    url: origin + "/service/relay-grant",
    urls: grant.urls,
    grants: ["account"],
  };
  test("signs domain, exact origin, account, challenge and nonce; returns only to the same issuer", async () => {
    const seen: { body: Record<string, string>; bearer: string | null }[] = [];
    const selected: string[] = [];
    let proof = "";
    const issuer = createAccountRelayIssuer({
      origin,
      account,
      current: () => true,
      directory: async (requested) => {
        selected.push(requested);
        return { origin, roles: { relay: role } };
      },
      sign: async (message) => {
        proof = new TextDecoder().decode(message);
        return "signature";
      },
      fetchImpl: async (url, options) => {
        const body = JSON.parse(String(options.body));
        expect(url.href).toBe(role.url);
        expect(options.credentials).toBe("omit");
        expect(options.redirect).toBe("error");
        seen.push({
          body,
          bearer: new Headers(options.headers).get("authorization"),
        });
        if (body.returnUsername) return Response.json({ returned: true });
        return Response.json(body.signature ? grant : puzzle);
      },
    });
    expect(selected).toBeEmpty();
    const obtained = await issuer.requestRelay();
    expect(selected).toEqual([origin]);
    expect(seen[0]).toEqual({ body: { account }, bearer: null });
    expect(proof).toBe(
      [
        "p2party/relay/account-grant/v1",
        origin,
        account,
        puzzle.challenge,
        seen[1].body.nonce,
      ].join("\0"),
    );
    expect(seen[1].body.signature).toBe("signature");
    expect(seen[1].bearer).toBeNull();
    await issuer.returnRelay(obtained);
    expect(seen[2]).toEqual({
      body: { returnUsername: grant.username },
      bearer: "Bearer " + grant.credential,
    });
  });
  test("never sends an account or proof to an absent, misbound or redirected role", async () => {
    for (const entry of [
      undefined,
      { origin: "https://another.operator.test", roles: { relay: role } },
      {
        origin,
        roles: {
          relay: {
            ...role,
            url: "https://another.operator.test/service/relay-grant",
          },
        },
      },
      { origin, roles: { relay: { ...role, grants: [] } } },
    ]) {
      let touched = false;
      const issuer = createAccountRelayIssuer({
        origin,
        account,
        current: () => true,
        directory: async () => entry,
        sign: async () => {
          touched = true;
          return "";
        },
        fetchImpl: async () => {
          touched = true;
          return Response.json({});
        },
      });
      await expect(issuer.requestRelay()).rejects.toThrow(
        /signed account relay/,
      );
      expect(touched).toBe(false);
    }
  });
});
