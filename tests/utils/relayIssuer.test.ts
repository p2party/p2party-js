import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { solveAdmissionWork } from "../../src/utils/admissionWork";
import {
  createSeatRelayIssuer,
  RelayRefusal,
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
