/**
 * Startup order and failures after the door review (finding 14), and the
 * rule that every ICE configuration of a room passes R1's filter (finding 9).
 */
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { configureRoom } from "../../src/rooms/environment";
import "../../src/rooms/groupSigningIdentity";
import { requireAllowedSigningSuite } from "../../src/session/contactIdentity";
import type { DoorInstance } from "../../src/rooms/doorAdmission";
import { consentedLookupUrls } from "../../src/rooms/roomLookup";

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

/**
 * Peer connections enough to open a room and make its links in Bun; they
 * never connect. Each shows a certificate in its descriptions, whose one
 * candidate is a private address (so a link with `useStun: "auto"` turns to
 * a lookup), finishes gathering `gatherMs` after its local description, and
 * records the ICE server URLs it was made with in `made`.
 */
async function withFakePeers<T>(
  run: (made: string[][]) => Promise<T>,
  gatherMs = 0,
): Promise<T> {
  await import("./support/environment");
  const pin = Array.from({ length: 32 }, () => "AB").join(":");
  const sdp = (type: "offer" | "answer") => ({
    type,
    sdp: `v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 ${pin}\r\na=setup:${type === "offer" ? "actpass" : "active"}\r\na=candidate:1 1 udp 2122260223 192.168.1.10 50000 typ host\r\n`,
  });
  const made: string[][] = [];
  const previous = globalThis.RTCPeerConnection;
  globalThis.RTCPeerConnection = class extends EventTarget {
    static generateCertificate = async () => ({}) as RTCCertificate;
    iceGatheringState = "new";
    iceConnectionState = "new";
    connectionState = "new";
    localDescription?: { type: string; sdp: string };
    constructor(config?: RTCConfiguration) {
      super();
      made.push(
        (config?.iceServers ?? []).flatMap((server) => [server.urls].flat()),
      );
    }
    createDataChannel(label: string) {
      return {
        label,
        ordered: true,
        maxPacketLifeTime: null,
        maxRetransmits: null,
        close() {},
      };
    }
    async createOffer() {
      return sdp("offer");
    }
    async createAnswer() {
      return sdp("answer");
    }
    async setLocalDescription(description: { type: string; sdp: string }) {
      this.localDescription = description;
      this.iceGatheringState = "gathering";
      setTimeout(() => {
        this.iceGatheringState = "complete";
        this.dispatchEvent(new Event("icegatheringstatechange"));
      }, gatherMs);
    }
    async setRemoteDescription() {}
    async addIceCandidate() {}
    async getStats() {
      return new Map();
    }
    close() {}
  } as unknown as typeof RTCPeerConnection;
  try {
    return await run(made);
  } finally {
    globalThis.RTCPeerConnection = previous;
  }
}

describe("a browser that contacted the door's operator, and agreed to its lookup server", () => {
  // As production lists one operator: its signaling at one origin, its
  // lookup and relay at another, under one key; another operator beside.
  const key = "ed25519.door";
  const signaling: DoorInstance = {
    origin: "https://signaling.door.example",
    operator: { key, name: "door" },
    roles: { signal: { url: "wss://signaling.door.example/ws" } },
  };
  const validator: DoorInstance = {
    origin: "https://validator.door.example",
    operator: { key, name: "door" },
    roles: {
      lookup: { urls: ["stun:stun.door.example:3478"] },
      relay: {
        url: "https://validator.door.example/service/relay-grant",
        urls: ["turn:turn.door.example:3478?transport=udp"],
        addresses: ["192.0.2.1"],
        bytesPerSecond: 32_000,
        grantSeconds: 900,
        grants: ["account"],
      },
    },
  };
  const other: DoorInstance = {
    origin: "https://other.example",
    operator: { key: "ed25519.other", name: "other" },
    roles: {
      signal: { url: "wss://other.example/ws" },
      lookup: { urls: ["stun:stun.other.example"] },
    },
  };
  const directory = [signaling, validator, other];
  const doorStun = "stun:stun.door.example:3478";
  const chosen = "stun:stun.chosen.example";
  // What the person agreed to: the door's operator's lookup after an
  // introduction (introductionLookupConsent), as the site's default service.
  const agreed = {
    origin: validator.origin,
    store: validator.origin,
    name: "door",
    url: doorStun,
  };
  const asAgreed = (entries: readonly DoorInstance[]) =>
    consentedLookupUrls(agreed, entries);

  /** The ICE server URLs of a coordinator's link to a newcomer (the
   * coordinator's answer to a door arrival takes the same path), made
   * after the room contacted the operators at `contacted`. */
  async function coordinatorLink(
    useStun: boolean | "auto",
    contacted: string[],
    confirm?: (entries: readonly DoorInstance[]) => readonly string[],
    listed: DoorInstance[] = directory,
  ) {
    return withFakePeers(async (made) => {
      const { createDynamicGroup, newDynamicGroupId } =
        await import("../../src/rooms/dynamicGroupTransport");
      const room = await createDynamicGroup({
        groupId: newDynamicGroupId(),
        founder: true,
        useStun,
        confirmLookup: async () => [chosen],
        ...(confirm && { confirmContactedLookup: confirm }),
        door: { instances: async () => listed },
      });
      try {
        // As the door's keeper reports holding the door there.
        for (const origin of contacted) room.enteredThrough(origin);
        await Bun.sleep(20);
        made.length = 0;
        await room.createInvite();
        return made.filter((urls) => urls.length);
      } finally {
        room.close();
      }
    });
  }

  test("without the option, nothing is added", async () => {
    expect(await coordinatorLink(true, [signaling.origin])).toEqual([[chosen]]);
  });

  test("a callback that returns nothing adds nothing; it is given the contacted operator's entries", async () => {
    const given: (readonly DoorInstance[])[] = [];
    expect(
      await coordinatorLink(true, [signaling.origin], (entries) => {
        given.push(entries);
        return [];
      }),
    ).toEqual([[chosen]]);
    expect(given.at(-1)).toEqual([signaling, validator]);
  });

  test("the agreed operator's lookup URL is added once this browser contacted it, and no relay", async () => {
    expect(await coordinatorLink(true, [], asAgreed)).toEqual([[chosen]]);
    expect(await coordinatorLink(true, [signaling.origin], asAgreed)).toEqual([
      [chosen, doorStun],
    ]);
  });

  test("another contacted operator's lookup is not added, even one at the agreed host", async () => {
    // Both contacted: only the agreed operator's.
    expect(
      await coordinatorLink(true, [signaling.origin, other.origin], asAgreed),
    ).toEqual([[chosen, doorStun]]);
    // Only the other contacted, and it lists the agreed operator's lookup:
    // it is not the operator the person agreed to.
    const posing: DoorInstance = {
      ...other,
      roles: { ...other.roles, lookup: { urls: [doorStun] } },
    };
    expect(
      await coordinatorLink(true, [other.origin], asAgreed, [
        signaling,
        validator,
        posing,
      ]),
    ).toEqual([[chosen]]);
  });

  test("with useStun false, the callback is never asked", async () => {
    let asked = 0;
    expect(
      await coordinatorLink(false, [signaling.origin], (entries) => {
        asked++;
        return asAgreed(entries);
      }),
    ).toEqual([]);
    expect(asked).toBe(0);
  });

  /**
   * The ICE server URLs of a guest's first link into the room, after it
   * knocked at the door: the directory arrives `directoryMs` after it is
   * asked for, each connection gathers for `gatherMs`, and the coordinator's
   * offer comes `offerMs` after the guest's room was made.
   */
  async function guestLink(
    useStun: boolean | "auto",
    { directoryMs = 0, gatherMs = 0, offerMs = 0 },
  ) {
    const { member } = await import("./support/rollingGroup");
    const { fakeSdp } = await import("./support/doorRoom");
    const coordinator = await member("Coordinator");
    return withFakePeers(async (made) => {
      const { createDynamicGroup, newDynamicGroupId } =
        await import("../../src/rooms/dynamicGroupTransport");
      const { ROLLING_VERSION } =
        await import("../../src/rooms/rollingGroupProtocol");
      const groupId = newDynamicGroupId();
      const room = await createDynamicGroup({
        groupId,
        useStun,
        confirmContactedLookup: asAgreed,
        door: {
          instances: () => Bun.sleep(directoryMs).then(() => directory),
          entered: {
            origin: signaling.origin,
            name: "quiet harbor",
            words: "one two three four",
            keys: {
              name: "quiet harbor",
              capability: new Uint8Array(32),
              pin: new Uint8Array(32),
              checkWord: "one",
              locator: "ab".repeat(64),
              locatorCommitment: "cd".repeat(64),
            },
            holdDoor: false,
          },
        },
      });
      try {
        await Bun.sleep(offerMs);
        made.length = 0;
        await room.answerInvite(
          {
            version: ROLLING_VERSION,
            groupId,
            id: newDynamicGroupId(),
            expiresAt: Date.now() + 60_000,
            anchor: "a".repeat(128),
            head: "b".repeat(128),
            coordinator: coordinator.card,
            description: {
              type: "offer",
              sdp: fakeSdp(coordinator.card.fingerprint, "actpass"),
            },
            // The coordinator names where the door was served (R1).
            served: [signaling.origin],
          },
          coordinator.card,
        );
        return made.filter((urls) => urls.length);
      } finally {
        room.close();
      }
    }, gatherMs);
  }

  test("a guest that knocked: its first link turns to the agreed lookup, though the directory came after the link was made", async () => {
    // The link's first connection and its scout use no ICE server; once its
    // candidates show no public address, 200 ms later, it turns to the
    // lookup, and reads the room's list then.
    expect(await guestLink("auto", { directoryMs: 50, gatherMs: 200 })).toEqual(
      [[doorStun]],
    );
  });

  test("a guest that knocked, with useStun true: the directory loads when its room is made, before its first link", async () => {
    expect(await guestLink(true, { offerMs: 20 })).toEqual([[doorStun]]);
  });
});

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
