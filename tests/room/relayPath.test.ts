import "./support/environment";
import { describe, expect, test } from "bun:test";
import { DynamicGroupLink } from "../../src/room/dynamicGroupLink";
import { selectedRemoteAddress } from "../../src/utils/iceObservation";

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
const relayed = (stats: RTCStatsReport, hosts?: ReadonlySet<string>) =>
  DynamicGroupLink.prototype.relayed.call(
    { link: { pc: { getStats: async () => stats } } } as never,
    hosts,
  );
const relayHosts = new Set(["203.0.113.9", "2001:db8::9"]);

describe("a link that may not use a relay (M3)", () => {
  test("a peer-reflexive address that is an operator's relay counts as relayed", async () => {
    const host = { type: "host", address: "192.0.2.1" };
    // The peer reached this browser from the operator's relay, offering no
    // relay candidate: the browser learned the relay's address.
    const viaRelay = report(host, { type: "prflx", address: "203.0.113.9" });
    expect(selectedRemoteAddress(viaRelay)).toBe("203.0.113.9");
    expect(await relayed(viaRelay, relayHosts)).toBe(true);
    expect(
      await relayed(
        report(host, { type: "prflx", address: "2001:DB8::9" }),
        relayHosts,
      ),
    ).toBe(true);
    // Not known as a relay: a direct path.
    expect(await relayed(viaRelay)).toBe(false);
    expect(
      await relayed(
        report(host, { type: "srflx", address: "198.51.100.4" }),
        relayHosts,
      ),
    ).toBe(false);
    // A relayed candidate on either end.
    expect(
      await relayed(
        report(
          { type: "relay", address: "203.0.113.9" },
          { type: "host", address: "198.51.100.4" },
        ),
      ),
    ).toBe(true);
  });
});
