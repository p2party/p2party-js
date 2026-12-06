import { testnet1Upgrade } from "@p2party/ledger-client";
import { observeSuitePolicy } from "../src/format.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import {
  requireActiveSuite,
  checkSuite,
  receivingSuites,
  suiteName,
} from "../src/format.mjs";
test("retiring receiving leaves migration signing and historical wallet decoding available", () => {
  const rules = { retiredReceives: [1], retiredSignatures: [] };
  assert.deepEqual(receivingSuites(), [1, 2]);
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
  assert.deepEqual(receivingSuites(), [2]);
  requireActiveSuite(1, "sign");
  checkSuite(1);
  assert.throws(() => requireActiveSuite(1, "receive"), /retired/);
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
