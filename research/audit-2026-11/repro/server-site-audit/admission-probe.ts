// Pure module: admission.ts imports only node:net. No DB, no network, no ports.
import {
  AdmissionController,
  admissionAddress,
  admissionLimits,
} from "../p2party-server/src/utils/admission.ts";

const out: Record<string, unknown> = { limits: admissionLimits };

// --- A. global new-identity budget is shared by everyone -------------------
{
  let now = 1_000_000;
  const guard = new AdmissionController(admissionLimits, () => now);
  let attackerAdmitted = 0;
  for (let i = 0; i < admissionLimits.newIdentitiesPerMinute; i++)
    if (guard.newIdentity()) attackerAdmitted++;
  const victimSameMinute = guard.newIdentity();
  now += 59_999;
  const victimLateSameWindow = guard.newIdentity();
  now += 2; // new window: attacker spends it again first
  for (let i = 0; i < admissionLimits.newIdentitiesPerMinute; i++) guard.newIdentity();
  const victimNextWindow = guard.newIdentity();
  out.A_globalIdentityBudget = {
    attackerAdmitted,
    victimSameMinute,
    victimLateSameWindow,
    victimNextWindowAfterAttackerRespends: victimNextWindow,
    minutesToFillPersistentCap:
      admissionLimits.persistentIdentities / admissionLimits.newIdentitiesPerMinute,
  };
}

// --- B. IPv6: every address in one /64 is its own bucket --------------------
{
  let now = 1_000_000;
  const guard = new AdmissionController(admissionLimits, () => now);
  const v6 = (i: number) =>
    admissionAddress(`2001:db8:aaaa:bbbb::${i.toString(16)}`, null, false)!;
  const distinctKeys = new Set([v6(1), v6(2), v6(3)]).size;

  // one /64 opens MAX_CONNECTIONS sockets, 32 per address
  let held = 0;
  const perAddress = admissionLimits.connectionsPerIp;
  const addresses = Math.ceil(admissionLimits.connections / perAddress);
  for (let a = 0; a < addresses; a++)
    for (let c = 0; c < perAddress; c++)
      if (guard.reserve(v6(a + 1), "aa".repeat(32))) held++;
  const victim = guard.reserve("198.51.100.7", "bb".repeat(32));
  out.B_ipv6 = {
    distinctBucketsForThreeAddressesInOneSlash64: distinctKeys,
    addressesUsedFromOneSlash64: addresses,
    socketsHeldByOneSlash64: held,
    globalCap: admissionLimits.connections,
    victimIpv4Admitted: victim !== undefined,
  };
}

// --- C. tracked-address table filled from one /64 ---------------------------
{
  let now = 1_000_000;
  const guard = new AdmissionController(admissionLimits, () => now);
  let attempts = 0;
  for (let i = 0; i < admissionLimits.trackedAddresses; i++) {
    const lease = guard.reserve(
      admissionAddress(`2001:db8:aaaa:bbbb:${(i >> 16).toString(16)}:${(i & 0xffff).toString(16)}::1`, null, false)!,
      "aa".repeat(32),
    );
    lease?.release(); // connect once and hang up: no socket stays open
    attempts++;
  }
  const victimNow = guard.reserve("198.51.100.7", "bb".repeat(32));
  now += 30_000;
  const victimAfter30s = guard.reserve("198.51.100.8", "bb".repeat(32));
  now += 30_001;
  const victimAfter60s = guard.reserve("198.51.100.9", "bb".repeat(32));
  out.C_trackedTable = {
    oneShotUpgradeAttemptsFromOneSlash64: attempts,
    victimAdmittedImmediately: victimNow !== undefined,
    victimAdmittedAfter30s: victimAfter30s !== undefined,
    victimAdmittedAfter60s: victimAfter60s !== undefined,
  };
}

// --- D. global new-membership budget ---------------------------------------
{
  let now = 1_000_000;
  const guard = new AdmissionController(admissionLimits, () => now);
  let admitted = 0;
  for (let i = 0; i < admissionLimits.newMembershipsPerMinute; i++)
    if (guard.newMembership()) admitted++;
  out.D_globalMembershipBudget = {
    attackerAdmitted: admitted,
    identitiesNeededAt60RoomMutationsPerMinute:
      admissionLimits.newMembershipsPerMinute /
      admissionLimits.roomMutationsPerIdentityPerMinute,
    victimJoinSameMinute: guard.newMembership(),
  };
}

console.log(JSON.stringify(out, null, 1));
