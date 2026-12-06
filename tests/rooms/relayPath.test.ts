import "./support/environment";
import { describe, expect, test } from "bun:test";
import { DynamicGroupLink } from "../../src/rooms/dynamicGroupLink";
import { canonicalIp } from "../../src/session/session";

/** A getStats() report whose selected pair joins these two candidates. */
function report(
  local: { type: string; address: string },
  remote: { type: string; address: string },
) {
  return new Map<string, Record<string, unknown>>([
    ["T", { id: "T", type: "transport", selectedCandidatePairId: "P" }],
    [
      "P",
      {
        id: "P",
        type: "candidate-pair",
        state: "succeeded",
        nominated: true,
        localCandidateId: "L",
        remoteCandidateId: "R",
      },
    ],
    ["L", { id: "L", candidateType: local.type, address: local.address }],
    ["R", { id: "R", candidateType: remote.type, address: remote.address }],
  ]) as unknown as RTCStatsReport;
}
/** relayed() of a link, from its connection's report. */
const relayed = (stats: RTCStatsReport, relayAddresses?: ReadonlySet<string>) =>
  DynamicGroupLink.prototype.relayed.call(
    { link: { pc: { getStats: async () => stats } } } as never,
    relayAddresses,
  );
const host = { type: "host", address: "192.0.2.1" };
const relays = new Set(["203.0.113.9", "2001:db8::9"]);

describe("a link that may not use a relay (M3)", () => {
  test("addresses compare in one form, names are no addresses", () => {
    expect(canonicalIp("203.0.113.9")).toBe("203.0.113.9");
    expect(canonicalIp("::ffff:203.0.113.9")).toBe("203.0.113.9");
    expect(canonicalIp("[::FFFF:CB00:7109]")).toBe("203.0.113.9");
    expect(canonicalIp("2001:DB8:0:0:0:0:0:9")).toBe("2001:db8::9");
    expect(canonicalIp("2001:db8::9")).toBe("2001:db8::9");
    expect(canonicalIp("relay.example")).toBeUndefined();
    expect(canonicalIp("4f1c.local")).toBeUndefined();
    expect(canonicalIp("fe80::1%en0")).toBeUndefined();
    expect(canonicalIp("256.1.1.1")).toBeUndefined();
  });

  test("a remote address the browser shows that is a known relay counts, in any form", async () => {
    for (const address of [
      "203.0.113.9",
      "::ffff:203.0.113.9",
      "2001:DB8:0:0::9",
    ])
      for (const type of ["prflx", "host", "srflx"])
        expect(await relayed(report(host, { type, address }), relays)).toBe(
          true,
        );
    // Any other address the browser shows: direct.
    for (const type of ["prflx", "host", "srflx"])
      expect(
        await relayed(report(host, { type, address: "198.51.100.4" }), relays),
      ).toBe(false);
  });

  test("a relayed candidate at either end counts", async () => {
    for (const [local, remote] of [
      [
        { type: "relay", address: "203.0.113.50" },
        { type: "host", address: "198.51.100.4" },
      ],
      [host, { type: "relay", address: "203.0.113.50" }],
    ])
      expect(await relayed(report(local, remote), new Set())).toBe(true);
  });

  test("a peer-reflexive remote whose address is hidden is accepted", async () => {
    // Chromium shows no address for a peer-reflexive remote: a member on
    // the same network (mDNS names), or behind an endpoint-dependent NAT.
    for (const address of ["", "4f1c.local"])
      expect(
        await relayed(report(host, { type: "prflx", address }), relays),
      ).toBe(false);
    // The local end found as peer-reflexive too, as on one network.
    expect(
      await relayed(
        report({ type: "prflx", address: "" }, { type: "prflx", address: "" }),
        relays,
      ),
    ).toBe(false);
    // The link a door's relay is allowed on looks at candidate types only.
    expect(
      await relayed(report(host, { type: "prflx", address: "203.0.113.9" })),
    ).toBe(false);
  });
});
