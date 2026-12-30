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
import { PrivateGroupChatHistory } from "../src/privateGroupChatHistory";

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

describe("reloading a transcript by page", () => {
  const text = { sender: "Alex", mine: false, text: "hello" };
  const file = { ...text, text: "", attachment: { mimeType: "text/plain" } };
  const storeFile = async (vault: GroupReload, id: number) => {
    const bytes = new TextEncoder().encode("saved file " + id);
    await vault.putAll([
      [["chat", id], { ...file, id, transferId: "file-" + id }],
      [
        ["attachments", id],
        { name: id + ".txt", size: bytes.length, type: "", lastModified: 1 },
      ],
      [["attachments", id, 0], bytes],
    ]);
  };

  test("a reload indexes every transfer but reads only files on the requested page", async () => {
    const original = await GroupReload.create(
      identity(),
      certificate,
      LIFETIME,
    );
    await storeFile(original, 1);
    await original.append({ ...text, id: 2, transferId: "text-2" });
    // A previous save of row 3 failed. Row 4 still belongs at its original key.
    await storeFile(original, 4);
    const claim = original.snapshot({})!;
    original.close(true);
    const { vault } = await GroupReload.restore(claim, LIFETIME);
    const history = new PrivateGroupChatHistory();
    const index = await vault.messageIndex();
    expect(index.map((row) => row.attachment?.file)).toEqual([
      undefined,
      undefined,
      undefined,
    ]);
    expect(history.restore(index)).toBe(4);
    expect(history.hasFile("file-1")).toBe(true);
    expect(history.hasFile("text-2")).toBe(true);
    expect(history.window(0, 4).map((row) => row.id)).toEqual([2]);
    const reads: number[] = [];
    const reader = {
      readMessage: (row: (typeof index)[number]) => {
        reads.push(row.id);
        return vault.readMessage(row);
      },
    };
    const signal = new AbortController().signal;
    await history.loadWindow(reader, 2, 4, signal);
    expect(reads).toEqual([4]);
    expect(await history.window(2, 4)[0].attachment?.file.text()).toBe(
      "saved file 4",
    );
    expect(history.append(text)).toBe(5);
    await history.loadWindow(reader, 0, 2, signal);
    await history.loadWindow(reader, 3, 5, signal);
    expect(reads).toEqual([4, 1]);
    expect(history.window(0, 5).map((row) => row.id)).toEqual([1, 2, 4, 5]);
    expect(await history.window(0, 2)[0].attachment?.file.text()).toBe(
      "saved file 1",
    );
    // Callers of the original eager API still receive all files.
    expect(
      (await vault.messages()).map((row) => row.attachment?.file.name),
    ).toEqual(["1.txt", undefined, "4.txt"]);
    vault.close();
  });

  test("one missing attachment leaves other rows usable and can be retried", async () => {
    const vault = await GroupReload.create(identity(), certificate, LIFETIME);
    await vault.put(["chat", 1], { ...file, id: 1 });
    await storeFile(vault, 2);
    const history = new PrivateGroupChatHistory();
    history.restore(await vault.messageIndex());
    const signal = new AbortController().signal;
    expect((await history.loadWindow(vault, 0, 2, signal)).failed).toBe(true);
    expect(history.window(0, 2).map((row) => row.id)).toEqual([2]);
    await storeFile(vault, 1);
    expect((await history.loadWindow(vault, 0, 2, signal)).failed).toBe(false);
    expect(history.window(0, 2).map((row) => row.id)).toEqual([1, 2]);
    vault.close();
  });

  test("leaving a page or clearing a room discards pending attachment reads", async () => {
    const history = new PrivateGroupChatHistory();
    const controller = new AbortController();
    const row = { ...file, id: 1, transferId: "first" };
    history.restore([row, { ...file, id: 2 }]);
    let reads = 0;
    const reader = {
      readMessage: async () => {
        reads++;
        return {
          ...row,
          attachment: { ...row.attachment, file: new File(["old"], "old") },
        };
      },
    };
    const loading = history.loadWindow(reader, 0, 2, controller.signal);
    controller.abort();
    await loading;
    expect(reads).toBe(1);
    expect(history.window(0, 2)).toEqual([]);
    const next = history.loadWindow(reader, 0, 2, new AbortController().signal);
    history.clear();
    history.append(text);
    await next;
    expect(history.hasFile("first")).toBe(false);
    expect(history.window(0, 2)).toEqual([{ ...text, id: 1 }]);
  });
});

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
