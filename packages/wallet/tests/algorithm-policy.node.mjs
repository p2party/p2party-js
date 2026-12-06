import { testnet1Upgrade } from "@p2party/ledger-client";
import { observeSuitePolicy } from "../src/format.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {
  requireActiveSuite,
  checkSuite,
  readSuiteRules,
  receivingSuites,
  suiteName,
} from "../src/format.mjs";
import { prepareNewWallet, restoreWallet } from "../src/browser/core.mjs";
import { prepareKit } from "../src/browser/receive-kit.mjs";

// What p2party.com passes today: the `wallet` part of its crypto-policy.json.
const NONE_RETIRED = { retiredReceives: [], retiredSignatures: [] };
test("retiring receiving leaves migration signing and historical wallet decoding available", () => {
  const rules = { retiredReceives: [1], retiredSignatures: [] };
  assert.deepEqual(receivingSuites(NONE_RETIRED), [1, 2]);
  assert.deepEqual(receivingSuites(rules), [2]);
  assert.equal(suiteName(2), "SLH-DSA-SHA2-192s");
  assert.throws(() => requireActiveSuite(1, "receive", rules), /retired/);
  requireActiveSuite(2, "receive", rules);
  requireActiveSuite(1, "sign", rules);
  assert.throws(
    () => requireActiveSuite(1, "sign", { ...rules, retiredSignatures: [1] }),
    /retired/,
  );
  checkSuite(1);
  assert.throws(() => requireActiveSuite(9, "receive", rules), /supported/);
});

test("a checked validator height narrows only new uses and rejects policy rollback", () => {
  const rule = {
    chainId: testnet1Upgrade.chainId,
    genesisHash: testnet1Upgrade.genesisHash,
    forHeight: "0x8",
    receiveSuites: [2],
    spendSuites: [1, 2],
  };
  observeSuitePolicy(rule);
  assert.deepEqual(receivingSuites(NONE_RETIRED), [2]);
  requireActiveSuite(1, "sign", NONE_RETIRED);
  checkSuite(1);
  assert.throws(
    () => requireActiveSuite(1, "receive", NONE_RETIRED),
    /retired/,
  );
  assert.throws(
    () => observeSuitePolicy({ ...rule, forHeight: "0x7" }),
    /older/,
  );
  assert.throws(
    () => observeSuitePolicy({ ...rule, receiveSuites: [1, 2] }),
    /conflicting/,
  );
  assert.throws(
    () => observeSuitePolicy({ ...rule, genesisHash: "0x0" }),
    /invalid/,
  );
});

test("the wallet carries no suite policy: every use names the retired suites", async () => {
  for (const rules of [
    undefined,
    {},
    { retiredReceives: [] },
    { retiredReceives: [], retiredSignatures: ["1"] },
    { retiredReceives: [], retiredSignatures: [], extra: [] },
  ]) {
    assert.throws(() => readSuiteRules(rules), /retired suites/);
    assert.throws(() => receivingSuites(rules), /retired suites/);
    assert.throws(() => requireActiveSuite(2, "sign", rules), /retired suites/);
    await assert.rejects(prepareNewWallet(2, rules), /retired suites/);
    await assert.rejects(
      prepareKit(2, rules, null, () => {}),
      /retired suites/,
    );
    await assert.rejects(restoreWallet("", "", rules), /retired suites/);
  }
});
