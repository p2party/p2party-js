import { describe, expect, test } from "bun:test";

import {
  runIdentityPurgeSettlement,
  runTerminalSettlement,
} from "../../src/utils/terminalSettlement";

describe("fail-closed terminal settlement", () => {
  test("storage cleanup failure cannot skip local deactivation or socket settlement", async () => {
    const order: string[] = [];
    const settling = runTerminalSettlement("room purge failed", [
      () => {
        order.push("deactivate");
      },
      () => {
        order.push("pin-attempt-cleanup");
        throw new Error("IndexedDB unavailable");
      },
      () => {
        order.push("disconnect");
      },
      () => {
        order.push("reconnect-survivors");
      },
    ]);

    await expect(settling).rejects.toBeInstanceOf(AggregateError);
    expect(order).toEqual([
      "deactivate",
      "pin-attempt-cleanup",
      "disconnect",
      "reconnect-survivors",
    ]);
  });

  test("each identity deletion failure still permits every delete", async () => {
    for (const failingDelete of ["x25519", "ed25519", "derivation"]) {
      const order: string[] = [];
      const settling = runIdentityPurgeSettlement({
        deleteIdentityX25519: () => {
          order.push("x25519");
          if (failingDelete === "x25519") throw new Error("x25519 delete");
        },
        deleteIdentityEd25519: () => {
          order.push("ed25519");
          if (failingDelete === "ed25519") throw new Error("ed25519 delete");
        },
        deleteIdentityDerivation: () => {
          order.push("derivation");
          if (failingDelete === "derivation")
            throw new Error("derivation delete");
        },
      });

      await expect(settling).rejects.toBeInstanceOf(AggregateError);
      expect(order).toEqual([
        "x25519",
        "ed25519",
        // The provenance flag describes the key that was just purged; leaving
        // it behind would let a fresh random identity inherit the claim that
        // it can be exported as a recovery phrase.
        "derivation",
      ]);
    }
  });
});
