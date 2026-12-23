// A room's vault across a reload (src/groupReload.ts), over fake-indexeddb:
// the page decides how long a reload may take and where it keeps the claim;
// the room names no storage key and keeps no timing of its own.
import "fake-indexeddb/auto";
import { describe, expect, test } from "bun:test";
import {
  GroupReload,
  readVaultClaim,
  type VaultClaim,
} from "../src/groupReload";
import type { GroupIdentity } from "../src/groupSigningIdentity";

const LIFETIME = { lifetimeMs: 15 * 60_000 };
const identity = () =>
  ({
    ed25519PublicKey: crypto.getRandomValues(new Uint8Array(32)),
    ed25519SecretKey: crypto.getRandomValues(new Uint8Array(64)),
    x25519PublicKey: crypto.getRandomValues(new Uint8Array(32)),
    x25519SecretKey: crypto.getRandomValues(new Uint8Array(32)),
    x25519CrossSignature: crypto.getRandomValues(new Uint8Array(64)),
  }) as unknown as GroupIdentity;
// A stand-in: the vault keeps the certificate as the browser hands it over.
const certificate = { expires: 0 } as unknown as RTCCertificate;

describe("a vault's snapshot and restore", () => {
  test("the page's state comes back with a claim that opens the vault once", async () => {
    const own = identity();
    const vault = await GroupReload.create(own, certificate, LIFETIME);
    await vault.put(["chat", "1"], { text: "hello" });
    const state = { state: { groupId: "g" }, discovery: "blind" as const };
    const snapshot = vault.snapshot(state)!;
    expect(snapshot).toMatchObject(state);
    expect(Object.keys(snapshot).sort()).toEqual(
      ["claim", "discovery", "expires", "id", "key", "state"].sort(),
    );
    expect(snapshot.key).toMatch(/^[0-9a-f]{64}$/u);
    expect(snapshot.expires).toBeGreaterThan(Date.now());
    expect(snapshot.expires).toBeLessThanOrEqual(Date.now() + 15 * 60_000);
    vault.close(true);

    // As a page reads it back from its own storage.
    const kept = JSON.parse(JSON.stringify(snapshot)) as unknown;
    const claim = readVaultClaim(kept, LIFETIME)!;
    expect(claim).toBeDefined();
    const restored = await GroupReload.restore(claim, LIFETIME);
    expect(restored.identity).toEqual(own);
    expect(await restored.vault.get(["chat", "1"])).toEqual({ text: "hello" });
    // Spent: a copy of the tab cannot open it again.
    await expect(GroupReload.restore(claim, LIFETIME)).rejects.toThrow(
      "already used",
    );
    restored.vault.close();
  });

  test("offline keys are wrapped for a single direction and disabling pickup shortens the next claim", async () => {
    const lifetime = { lifetimeMs: 24 * 60 * 60_000 };
    const vault = await GroupReload.create(identity(), certificate, lifetime);
    const seed = crypto.getRandomValues(new Uint8Array(32));
    await vault.saveTextKey(["room", "a", "b"], seed);
    const wrapped = await vault.get(["offline-key", "room", "a", "b"]);
    await vault.put(["offline-key", "room", "b", "a"], wrapped);
    await expect(vault.loadTextKey(["room", "b", "a"])).rejects.toThrow();
    const claim = vault.snapshot({})!;
    vault.close(true);
    const restored = await GroupReload.restore(claim, lifetime, LIFETIME);
    expect(await restored.vault.loadTextKey(["room", "a", "b"])).toEqual(seed);
    expect(readVaultClaim(restored.vault.snapshot({}), LIFETIME)).toBeDefined();
    restored.vault.close();
  });
  test("a claim that is malformed, spent in time or from too far ahead opens nothing", () => {
    const good: VaultClaim = {
      id: crypto.randomUUID(),
      claim: crypto.randomUUID(),
      key: "ab".repeat(32),
      expires: Date.now() + 60_000,
    };
    expect(readVaultClaim(good, LIFETIME)).toEqual(good);
    for (const bad of [
      undefined,
      null,
      "claim",
      { ...good, key: "AB".repeat(32) },
      { ...good, key: "ab".repeat(31) },
      { ...good, claim: 1 },
      { ...good, expires: Date.now() - 1 },
      { ...good, expires: Date.now() + 16 * 60_000 },
      { ...good, expires: 1.5 },
    ])
      expect(readVaultClaim(bad, LIFETIME)).toBeUndefined();
  });

  test("the page names the lifetime; the room assumes none", async () => {
    for (const lifetime of [
      undefined,
      {},
      { lifetimeMs: 0 },
      { lifetimeMs: 1.5 },
    ])
      await expect(
        GroupReload.create(identity(), certificate, lifetime as never),
      ).rejects.toBeInstanceOf(RangeError);
    // A vault whose lifetime has passed hands out no snapshot.
    const vault = await GroupReload.create(identity(), certificate, {
      lifetimeMs: 1,
    });
    await Bun.sleep(5);
    expect(vault.snapshot({})).toBeUndefined();
    vault.close();
  });

  test("the room touches no tab storage", async () => {
    const before = Object.getOwnPropertyDescriptor(
      globalThis,
      "sessionStorage",
    );
    Object.defineProperty(globalThis, "sessionStorage", {
      configurable: true,
      get() {
        throw new Error("the room read sessionStorage");
      },
    });
    try {
      const vault = await GroupReload.create(identity(), certificate, LIFETIME);
      const claim = readVaultClaim(vault.snapshot({ seat: 1 }), LIFETIME)!;
      vault.close(true);
      const restored = await GroupReload.restore(claim, LIFETIME);
      restored.vault.close();
    } finally {
      if (before) Object.defineProperty(globalThis, "sessionStorage", before);
      else delete (globalThis as { sessionStorage?: unknown }).sessionStorage;
    }
  });
});
