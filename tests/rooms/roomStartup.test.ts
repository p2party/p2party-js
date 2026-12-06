/**
 * Startup order and failures after the door review (finding 14), and the
 * rule that every ICE configuration of a room passes R1's filter (finding 9).
 */
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { configureRoom } from "../../src/rooms/environment";
import "../../src/rooms/groupSigningIdentity";
import { requireAllowedSigningSuite } from "../../src/session/contactIdentity";

describe("finding 14: the crypto policy applies after configureRoom", () => {
  test("a policy configured after the room's modules loaded reaches the session layer", () => {
    // The signing module loaded above, with the SDK's default policy.
    expect(() => requireAllowedSigningSuite("ML-DSA-65")).not.toThrow();
    configureRoom({
      cryptoPolicy: {
        identity: ["Ed25519"],
        keyAgreement: ["X25519"],
        pinAuthentication: ["CPace"],
        hybridSuites: ["hybrid-mlkem1024"],
      },
    });
    expect(() => requireAllowedSigningSuite("ML-DSA-65")).toThrow("disabled");
    expect(() => requireAllowedSigningSuite("Ed25519")).not.toThrow();
    // And back, as the tests that follow expect.
    configureRoom({
      cryptoPolicy: {
        identity: ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s"],
        keyAgreement: ["X25519"],
        pinAuthentication: ["CPace"],
        hybridSuites: [
          "hybrid-mlkem512",
          "hybrid-mlkem768",
          "hybrid-mlkem1024",
        ],
      },
    });
    expect(() => requireAllowedSigningSuite("ML-DSA-65")).not.toThrow();
  });
});

describe("finding 9: every ICE configuration of a room passes R1", () => {
  const dir = new URL("../../src/rooms/", import.meta.url);
  const sources = Object.fromEntries(
    readdirSync(dir)
      .filter((f) => f.endsWith(".ts"))
      .map((f) => [f, readFileSync(new URL(f, dir), "utf8")]),
  );
  test("peer connections are made in two places, from a filtered list or none", () => {
    const makers = Object.entries(sources)
      .filter(([, text]) => text.includes("new RTCPeerConnection("))
      .map(([file]) => file)
      .sort();
    expect(makers).toEqual(["volunteerChannels.ts", "volunteerTransport.ts"]);
    // The volunteer transport's own connection uses no ICE server at all.
    expect(sources["volunteerTransport.ts"]).toMatch(
      /new RTCPeerConnection\(\{\s*iceServers: \[\],/u,
    );
    // The room's links take their list from the link runtime, and a relay
    // only from a grant of the operator whose door the link came through
    // (operatorRelay.ts): nothing else.
    expect(sources["volunteerChannels.ts"]).toMatch(
      /iceConfig\(options\.useStun \? \(options\.lookupUrls \?\? \[\]\) : \[\]\)/u,
    );
    expect(sources["volunteerChannels.ts"]).toMatch(
      /iceServers: \[\s*\.\.\.\(lookup\.iceServers \?\? \[\]\),\s*\.\.\.\(options\.relayServers \?\? \[\]\),?\s*\]/u,
    );
    expect(sources["dynamicGroupTransport.ts"]).toMatch(
      /relay && \{ relay: relay\.servers, allowRelay: true \}/u,
    );
  });
  test("the transport hands no unfiltered lookup list to a link or an introduction", () => {
    const transport = sources["dynamicGroupTransport.ts"];
    // Every list handed on is iceUrls(), the R1 filter.
    const handed = [
      ...transport.matchAll(/lookupUrls(?::\s*([^,\n]+))?[,\n]/gu),
    ]
      .map((m) => m[0].trim())
      .filter((m) => !m.startsWith("lookupUrls.") && m !== "lookupUrls,");
    for (const use of handed)
      if (use.startsWith("lookupUrls:")) expect(use).toMatch(/iceUrls\(/u);
    expect(transport).not.toMatch(/^\s*lookupUrls,\s*$/mu);
    expect(transport).toMatch(/lookupUrls: iceUrls\(\),/u);
    expect(transport).toMatch(/filterLookup: \(urls\) => iceUrls\(urls\)/u);
    // Introductions apply the room's filter to whatever list they chose.
    expect(sources["groupIntroduction.ts"]).toMatch(
      /filterLookup: \(urls\) => group\.filterLookup\(urls\)/u,
    );
    expect(sources["blindConnection.ts"]).toMatch(
      /const urls = options\.filterLookup \? options\.filterLookup\(chosen\) : chosen;/u,
    );
  });
});

/** A peer connection that only shows a certificate, enough to open a room
 * in Bun; it never connects. */
async function withFakePeers<T>(run: () => Promise<T>): Promise<T> {
  await import("./support/environment");
  const pin = Array.from({ length: 32 }, () => "AB").join(":");
  const previous = globalThis.RTCPeerConnection;
  globalThis.RTCPeerConnection = class {
    static generateCertificate = async () => ({}) as RTCCertificate;
    createDataChannel() {}
    async createOffer() {
      return {
        type: "offer",
        sdp: `v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 ${pin}\r\na=setup:actpass\r\n`,
      };
    }
    close() {}
  } as unknown as typeof RTCPeerConnection;
  try {
    return await run();
  } finally {
    globalThis.RTCPeerConnection = previous;
  }
}

describe("finding 5: a coordinator that keeps its address from others", () => {
  test("admits nobody new", async () => {
    await withFakePeers(async () => {
      const { createDynamicGroup, newDynamicGroupId } =
        await import("../../src/rooms/dynamicGroupTransport");
      const states: { canInvite: boolean }[] = [];
      const room = await createDynamicGroup({
        groupId: newDynamicGroupId(),
        founder: true,
        allowDirect: false,
        onState: (state) => states.push(state),
      });
      try {
        expect(states.at(-1)?.canInvite).toBe(false);
        await expect(room.createInvite()).rejects.toThrow(
          "keeps its address from other members",
        );
      } finally {
        room.close();
      }
    });
  });
});

describe("finding 14: a failed start of the envelope session is surfaced and retried", () => {
  test("the page hears of it, and the room tries again", async () => {
    const { createDynamicGroup, newDynamicGroupId } =
      await import("../../src/rooms/dynamicGroupTransport");
    let attempts = 0;
    const errors: [string, string][] = [];
    await withFakePeers(async () => {
      const room = await createDynamicGroup({
        groupId: newDynamicGroupId(),
        founder: true,
        envelopes: {
          createGroupEnvelopes: async () => {
            attempts++;
            throw Error("HQC-5 is unavailable");
          },
        } as never,
        onError: (text, problem) => errors.push([text, problem]),
      });
      const deadline = Date.now() + 5000;
      while (attempts < 2 && Date.now() < deadline) await Bun.sleep(25);
      room.close();
    });
    expect(attempts).toBeGreaterThanOrEqual(2);
    // A code and its plain wording: the cause's own text stays inside.
    expect(errors[0]).toEqual([
      "This browser could not start the room's encryption. It keeps trying.",
      "encryption",
    ]);
  });
});
