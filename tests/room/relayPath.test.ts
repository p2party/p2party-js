import "./support/environment";
import { describe, expect, test } from "bun:test";
import { DynamicGroupLink } from "../../src/room/dynamicGroupLink";
import { canonicalIp } from "../../src/session";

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
/** relayed() of a link whose peer named these candidate addresses. */
const relayed = (
  stats: RTCStatsReport,
  relayAddresses?: ReadonlySet<string>,
  signalled: ReadonlySet<string> = new Set(),
) =>
  DynamicGroupLink.prototype.relayed.call(
    { link: { pc: { getStats: async () => stats }, signalled } } as never,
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

  test("a remote address that is a known relay counts, in any form", async () => {
    for (const address of [
      "203.0.113.9",
      "::ffff:203.0.113.9",
      "2001:DB8:0:0::9",
    ])
      expect(
        await relayed(report(host, { type: "prflx", address }), relays),
      ).toBe(true);
    // Whatever type the peer claimed for a relay's address.
    for (const type of ["host", "srflx"])
      expect(
        await relayed(
          report(host, { type, address: "203.0.113.9" }),
          relays,
          new Set(["203.0.113.9"]),
        ),
      ).toBe(true);
    // Known relays, and an address the peer named: direct.
    expect(
      await relayed(
        report(host, { type: "prflx", address: "198.51.100.4" }),
        relays,
        new Set(["198.51.100.4"]),
      ),
    ).toBe(false);
    // Known relays do not excuse a peer-reflexive address nobody named:
    // another operator's relay looks the same.
    expect(
      await relayed(
        report(host, { type: "prflx", address: "198.51.100.4" }),
        relays,
      ),
    ).toBe(true);
    // A relayed candidate at either end.
    expect(
      await relayed(
        report(
          { type: "relay", address: "203.0.113.9" },
          { type: "host", address: "198.51.100.4" },
        ),
        new Set(),
      ),
    ).toBe(true);
  });

  test("a peer-reflexive remote nobody named fails closed", async () => {
    const prflx = report(host, { type: "prflx", address: "203.0.113.50" });
    // No relay address known (a directory that names its relays by name).
    expect(await relayed(prflx, new Set())).toBe(true);
    // The peer named that address: its own, learned before its candidate.
    expect(await relayed(prflx, new Set(), new Set(["203.0.113.50"]))).toBe(
      false,
    );
    // A remote address in no IP form.
    expect(
      await relayed(
        report(host, { type: "prflx", address: "4f1c.local" }),
        relays,
      ),
    ).toBe(true);
    // A candidate the peer named is not peer-reflexive.
    expect(
      await relayed(
        report(host, { type: "srflx", address: "198.51.100.4" }),
        new Set(),
      ),
    ).toBe(false);
    // The link a door's relay is allowed on looks at candidate types only.
    expect(await relayed(prflx)).toBe(false);
  });
});
