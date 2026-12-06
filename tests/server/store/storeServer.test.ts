import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadTestModule } from "../../../packages/crypto/src/testModule";
import { deliveryProfileHash } from "../../../packages/rendezvous/src/derivations";
import { ingressWindow } from "../../../packages/rendezvous/src/publicWindow";
import {
  carrierObjectWireBytes,
  PROTOTYPE_DELIVERY_PROFILE_V0,
  selectPrototypeDeliveryProfile,
} from "../../../packages/rendezvous/src/profile";
import { PrototypeStoreClient } from "../../../packages/rendezvous/src/storeClient";
import { SqliteStorePersistence } from "../../../server/store/storeSqlite";
import { emptyStoreWindowState } from "../../../server/store/storePersistence";
import {
  PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS,
  PROTOTYPE_STORE_MIN_RETENTION_WINDOWS,
} from "../../../packages/rendezvous/src/constants";
import { PROTOTYPE_STORE_SWEEP_BATCH_WINDOWS } from "../../../server/store/constants";
import {
  PROTOTYPE_STORE_MEDIA_TYPES,
  PROTOTYPE_STORE_ROUTES,
} from "../../../packages/rendezvous/src/storeRoutes";
import {
  decodePublicAllocationResultV1,
  encodePublicAllocationRequestV1,
  encodePublicAppendRequestV1,
} from "../../../packages/rendezvous/src/storeWire";

import type { Subprocess } from "bun";

/**
 * The entrypoint is a script with no exports, so it is tested the way it is
 * run: as a process. That is also the only way to test the property under
 * examination — what a *refused* start leaves behind on disk — because the
 * refusal is `process.exit`, which a same-process test cannot survive.
 */
const ENTRYPOINT = join(
  import.meta.dir,
  "../../../server/store/storeServer.ts",
);
const REPO_ROOT = join(import.meta.dir, "../../..");

const hex = (value: Uint8Array): string =>
  [...value].map((byte) => byte.toString(16).padStart(2, "0")).join("");

const root = mkdtempSync(join(tmpdir(), "p2party-store-server-"));

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const spawnStore = (
  env: Record<string, string>,
): Subprocess<"ignore", "pipe", "pipe"> =>
  Bun.spawn([process.execPath, "--conditions=p2party-source", "run", ENTRYPOINT], {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });

/**
 * An ephemeral port the kernel just handed back, so two of these tests (or two
 * developers) never collide on a literal. Ephemeral ranges sit far above the
 * entrypoint's 5001 floor; the assertion is there so a machine configured
 * otherwise fails loudly rather than mysteriously.
 */
const freePort = (): number => {
  const probe = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: () => new Response(""),
  });
  const port = probe.port;
  void probe.stop(true);
  expect(port).toBeGreaterThanOrEqual(5001);
  return port ?? 0;
};

const waitForHealth = async (
  child: Subprocess<"ignore", "pipe", "pipe">,
  port: number,
): Promise<void> => {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (child.exitCode !== null)
      throw new Error(
        `the store exited with ${String(child.exitCode)}: ${await new Response(
          child.stderr,
        ).text()}`,
      );
    try {
      const response = await fetch(`http://127.0.0.1:${String(port)}/health`);
      if (response.ok) {
        await response.arrayBuffer();
        return;
      }
    } catch {
      // Not listening yet.
    }
    await Bun.sleep(250);
  }
  throw new Error("the store never answered /health");
};

describe("prototype store entrypoint", () => {
  test("the experimental schedule pins the client handshake and survives a refused profile change", async () => {
    const directory = join(root, "experimental-profile");
    mkdirSync(directory);
    const databasePath = join(directory, "store.sqlite");
    const name = "experimental-critical-later-v1";
    const profile = selectPrototypeDeliveryProfile(name);
    const pinned = selectPrototypeDeliveryProfile();
    const digest = await deliveryProfileHash(profile);
    const pinnedDigest = await deliveryProfileHash(pinned);
    expect(hex(digest)).not.toBe(hex(pinnedDigest));
    const nowMs = () => BigInt(Date.now());
    const chainStart = ingressWindow(profile.deliveryWindowMs, nowMs());
    const port = freePort();
    const base = {
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_WINDOW_MS: String(profile.deliveryWindowMs),
      P2PARTY_STORE_CHAIN_START: String(chainStart),
      P2PARTY_STORE_PORT: String(port),
      P2PARTY_STORE_DB: databasePath,
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
    };
    const store = spawnStore({ ...base, P2PARTY_STORE_DELIVERY_PROFILE: name });
    try {
      await waitForHealth(store, port);
      const paths: string[] = [];
      const options = {
        origin: `http://127.0.0.1:${String(port)}`,
        module: await loadTestModule(),
        nowMs,
        fetch: ((input: RequestInfo | URL, init?: RequestInit) => {
          paths.push(new URL(String(input)).pathname);
          return fetch(input, init);
        }) as typeof fetch,
      };
      await expect(
        PrototypeStoreClient.connect({
          ...options,
          profile: pinned,
          profileHash: digest,
        }),
      ).rejects.toThrow(
        "the delivery profile hash does not match the local profile",
      );
      expect(paths).toEqual([]);
      await expect(
        PrototypeStoreClient.connect({
          ...options,
          profile: pinned,
          profileHash: pinnedDigest,
        }),
      ).rejects.toThrow(/not compatible with this prototype delivery profile/);
      expect(paths).toEqual([PROTOTYPE_STORE_ROUTES.descriptor]);

      const client = await PrototypeStoreClient.connect({
        ...options,
        profile,
        profileHash: digest,
      });
      expect(client.descriptor.supportedDeliveryProfileHashes.map(hex)).toEqual(
        [hex(digest)],
      );
      const nextWindow = ingressWindow(profile.deliveryWindowMs, nowMs()) + 1n;
      expect((await client.scanWindow(nextWindow)).status).toBe("not-final");
      expect(client.faults).toEqual([]);
    } finally {
      store.kill("SIGTERM");
      await store.exited;
    }

    const metadata = () => {
      const db = new Database(databasePath, { readonly: true });
      try {
        return Object.fromEntries(
          db
            .query<{ key: string; value: string }, []>(
              "SELECT key, value FROM meta",
            )
            .all()
            .map(({ key, value }) => [key, value]),
        );
      } finally {
        db.close();
      }
    };
    const before = metadata();
    expect(before.deliveryProfileHash).toBe(hex(digest));
    expect(before.chainStartIngressWindow).toBe(String(chainStart));
    const restart = spawnStore({
      ...base,
      P2PARTY_STORE_DELIVERY_PROFILE: "pinned",
    });
    const deadline = setTimeout(() => restart.kill("SIGKILL"), 10_000);
    try {
      expect(await restart.exited).toBe(1);
      expect(await new Response(restart.stderr).text()).toContain(
        "another delivery profile",
      );
    } finally {
      clearTimeout(deadline);
    }
    expect(metadata()).toEqual(before);
  }, 30_000);

  test("a refused start anchors nothing, so the next launch is free to choose", async () => {
    const directory = join(root, "recovery");
    mkdirSync(directory, { recursive: true });
    const databasePath = join(directory, "store.sqlite");
    const keyFilePath = join(directory, "store.key");

    const base = {
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_DB: databasePath,
      P2PARTY_STORE_KEY_FILE: keyFilePath,
    };

    // Window 1 is 1970: the descriptor anchored there expired decades ago,
    // so `create` refuses. Nothing is signed and nothing is served.
    const refused = spawnStore({
      ...base,
      P2PARTY_STORE_CHAIN_START: "1",
      P2PARTY_STORE_PORT: String(freePort()),
    });
    const refusal = await new Response(refused.stderr).text();
    expect(await refused.exited).toBe(1);
    expect(refusal).toContain("cannot serve the chain anchored at window 1");

    // The anchor must not survive a start that never produced a signature:
    // a committed chain start is the one thing a later launch cannot move.
    const afterRefusal = new SqliteStorePersistence(databasePath);
    try {
      expect(afterRefusal.loadMeta("chainStartIngressWindow")).toBeNull();
      expect(afterRefusal.loadMeta("deliveryProfileHash")).toBeNull();
      expect(await afterRefusal.lastFinalizedWindow()).toBeNull();
    } finally {
      afterRefusal.close();
    }

    // So the same database now accepts a different, valid chain start.
    const chainStart = ingressWindow(
      PROTOTYPE_DELIVERY_PROFILE_V0.deliveryWindowMs,
      BigInt(Date.now()),
    );
    const port = freePort();
    const started = spawnStore({
      ...base,
      P2PARTY_STORE_CHAIN_START: String(chainStart),
      P2PARTY_STORE_PORT: String(port),
    });
    try {
      await waitForHealth(started, port);
    } finally {
      started.kill("SIGTERM");
      await started.exited;
    }

    const afterStart = new SqliteStorePersistence(databasePath);
    try {
      expect(afterStart.loadMeta("chainStartIngressWindow")).toBe(
        String(chainStart),
      );
      expect(afterStart.loadMeta("deliveryProfileHash")).toBe(
        hex(await deliveryProfileHash(PROTOTYPE_DELIVERY_PROFILE_V0)),
      );
    } finally {
      afterStart.close();
    }
  }, 60_000);

  test("it refuses without both gate flags and anchors nothing", async () => {
    const databasePath = join(root, "gated.sqlite");
    const child = spawnStore({
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "",
      P2PARTY_STORE_DB: databasePath,
      P2PARTY_STORE_KEY_FILE: join(root, "gated.key"),
    });
    const refusal = await new Response(child.stderr).text();
    expect(await child.exited).toBe(1);
    expect(refusal.trim()).toBe(
      "p2party store prototype: set P2PARTY_STORE_PROTOTYPE=1 and P2PARTY_STORE_OPEN_ALLOCATION=1 to run this non-conformant prototype",
    );
    // The gate is checked before the database is opened at all.
    expect(await Bun.file(databasePath).exists()).toBe(false);
  }, 30_000);

  test("the entrypoint passes a configured admission hook", async () => {
    const directory = join(root, "admission");
    mkdirSync(directory, { recursive: true });
    // Admits a token whose first byte is 7 on every route, refuses the rest.
    const hookPath = join(directory, "hook.mjs");
    writeFileSync(
      hookPath,
      `export default {
  authorize(request) {
    return request.privacyPassToken[0] === 7
      ? new Uint8Array(32).fill(request.route === "allocation" ? 1 : 2)
      : null;
  },
};
`,
    );
    const port = freePort();
    const child = spawnStore({
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_PORT: String(port),
      P2PARTY_STORE_DB: join(directory, "store.sqlite"),
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
      P2PARTY_STORE_ADMISSION_MODULE: hookPath,
    });
    try {
      await waitForHealth(child, port);
      const origin = `http://127.0.0.1:${String(port)}`;
      const health = (await (await fetch(`${origin}/health`)).json()) as {
        window: string;
      };
      // The next window is open for both writes whenever this test runs.
      const target = BigInt(health.window) + 1n;
      const profileHash = await deliveryProfileHash(
        PROTOTYPE_DELIVERY_PROFILE_V0,
      );
      const postBody = async (
        path: string,
        mediaType: string,
        body: Uint8Array,
        headers: Record<string, string> = {},
      ): Promise<Response> => {
        const buffer = new ArrayBuffer(body.byteLength);
        new Uint8Array(buffer).set(body);
        return fetch(`${origin}${path}`, {
          method: "POST",
          headers: { "content-type": mediaType, ...headers },
          body: buffer,
        });
      };
      const allocation = async (tokenByte: number): Promise<string> => {
        const response = await postBody(
          PROTOTYPE_STORE_ROUTES.allocation,
          PROTOTYPE_STORE_MEDIA_TYPES.allocationRequest,
          encodePublicAllocationRequestV1({
            version: 1,
            deliveryProfileHash: profileHash,
            ingressWindow: target,
            allocationEd25519PublicKey: new Uint8Array(32).fill(tokenByte + 1),
            privacyPassToken: new Uint8Array(32).fill(tokenByte),
          }),
        );
        const result = decodePublicAllocationResultV1(
          new Uint8Array(await response.arrayBuffer()),
        );
        return result.kind === "allocated" ? "allocated" : result.value.status;
      };
      expect(await allocation(0)).toBe("invalid-token");
      expect(await allocation(7)).toBe("allocated");

      const cover = encodePublicAppendRequestV1({
        version: 1,
        bucket: {
          deliveryProfileHash: profileHash,
          ingressWindow: target,
          sizeClass: 0,
        },
        exactFixedObject: new Uint8Array(
          carrierObjectWireBytes(PROTOTYPE_DELIVERY_PROFILE_V0, 0, profileHash),
        ),
        admission: null,
      });
      const refused = await postBody(
        PROTOTYPE_STORE_ROUTES.append,
        PROTOTYPE_STORE_MEDIA_TYPES.appendRequest,
        cover,
      );
      expect(refused.status).toBe(403);
      await refused.arrayBuffer();
      const admitted = await postBody(
        PROTOTYPE_STORE_ROUTES.append,
        PROTOTYPE_STORE_MEDIA_TYPES.appendRequest,
        cover,
        { authorization: `Bearer ${hex(new Uint8Array(32).fill(7))}` },
      );
      expect(admitted.status).toBe(200);
      await admitted.arrayBuffer();
    } finally {
      child.kill("SIGTERM");
      await child.exited;
    }
  }, 60_000);

  test("the entrypoint refuses an admission module without an authorize function", async () => {
    const directory = join(root, "admission-invalid");
    mkdirSync(directory, { recursive: true });
    const hookPath = join(directory, "hook.mjs");
    writeFileSync(hookPath, "export default { allow: true };\n");
    const child = spawnStore({
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_PORT: String(freePort()),
      P2PARTY_STORE_DB: join(directory, "store.sqlite"),
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
      P2PARTY_STORE_ADMISSION_MODULE: hookPath,
    });
    // A store that started anyway is stopped by its own PID, never left
    // listening; the bound is on the failure path only.
    const outcome = await Promise.race([
      child.exited,
      Bun.sleep(20_000).then(() => "still running" as const),
    ]);
    if (outcome === "still running") {
      child.kill("SIGTERM");
      await child.exited;
    }
    expect(outcome).toBe(1);
    expect(await new Response(child.stderr).text()).toContain(
      "P2PARTY_STORE_ADMISSION_MODULE",
    );
  }, 30_000);

  test("the entrypoint sweeps windows past its retention", async () => {
    const directory = join(root, "retention");
    mkdirSync(directory, { recursive: true });
    const databasePath = join(directory, "store.sqlite");
    const chainStart =
      ingressWindow(
        PROTOTYPE_DELIVERY_PROFILE_V0.deliveryWindowMs,
        BigInt(Date.now()),
      ) - 2n;
    // Rows far older than any retention, planted before the store starts:
    // only a sweep the entrypoint runs on its own can remove them.
    const planted = Array.from(
      { length: PROTOTYPE_STORE_SWEEP_BATCH_WINDOWS + 4 },
      (_, index) => chainStart - 500n + BigInt(index),
    );
    const seed = new SqliteStorePersistence(databasePath);
    try {
      for (const window of planted)
        await seed.saveWindow(emptyStoreWindowState(window));
    } finally {
      seed.close();
    }
    const port = freePort();
    const child = spawnStore({
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_PORT: String(port),
      P2PARTY_STORE_DB: databasePath,
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
      P2PARTY_STORE_CHAIN_START: String(chainStart),
      P2PARTY_STORE_RETENTION_WINDOWS: String(
        PROTOTYPE_STORE_MIN_RETENTION_WINDOWS,
      ),
    });
    let remaining = planted.length;
    let finalized = 0;
    try {
      await waitForHealth(child, port);
      // Polled rather than timed: the assertion is the rows left, however
      // long the sweep takes to reach them.
      for (let attempt = 0; attempt < 120 && remaining > 0; attempt++) {
        await Bun.sleep(250);
        const db = new Database(databasePath, {
          readonly: true,
          safeIntegers: true,
        });
        try {
          remaining = Number(
            db
              .query<{ rows: bigint }, [bigint]>(
                'SELECT count(*) AS rows FROM "window" WHERE "window" < ?',
              )
              .get(chainStart)?.rows ?? 0n,
          );
          finalized = Number(
            db
              .query<{ rows: bigint }, []>(
                'SELECT count(*) AS rows FROM "window" WHERE finalized = 1',
              )
              .get()?.rows ?? 0n,
          );
        } finally {
          db.close();
        }
      }
    } finally {
      child.kill("SIGTERM");
      await child.exited;
    }
    expect(remaining).toBe(0);
    expect(finalized).toBeGreaterThan(0);
  }, 90_000);

  test("a store restarted with a different retention refuses to start and says why", async () => {
    const directory = join(root, "retention-changed");
    mkdirSync(directory, { recursive: true });
    const databasePath = join(directory, "store.sqlite");
    const chainStart =
      ingressWindow(
        PROTOTYPE_DELIVERY_PROFILE_V0.deliveryWindowMs,
        BigInt(Date.now()),
      ) - 1n;
    const base = {
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_DB: databasePath,
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
      P2PARTY_STORE_CHAIN_START: String(chainStart),
    };
    const retention = PROTOTYPE_STORE_MIN_RETENTION_WINDOWS;
    const launch = async (windows: number): Promise<void> => {
      const port = freePort();
      const child = spawnStore({
        ...base,
        P2PARTY_STORE_PORT: String(port),
        P2PARTY_STORE_RETENTION_WINDOWS: String(windows),
      });
      try {
        await waitForHealth(child, port);
        // Polled, not timed: wait until the chain has a signed window.
        for (let attempt = 0; attempt < 120; attempt++) {
          const db = new Database(databasePath, {
            readonly: true,
            safeIntegers: true,
          });
          let finalized = 0n;
          try {
            finalized =
              db
                .query<{ rows: bigint }, []>(
                  'SELECT count(*) AS rows FROM "window" WHERE finalized = 1',
                )
                .get()?.rows ?? 0n;
          } finally {
            db.close();
          }
          if (finalized > 0n) return;
          await Bun.sleep(250);
        }
        throw new Error("the store never finalized a window");
      } finally {
        child.kill("SIGTERM");
        await child.exited;
      }
    };
    await launch(retention);

    const changed = spawnStore({
      ...base,
      P2PARTY_STORE_PORT: String(freePort()),
      P2PARTY_STORE_RETENTION_WINDOWS: String(retention + 1),
    });
    const outcome = await Promise.race([
      changed.exited,
      Bun.sleep(20_000).then(() => "still running" as const),
    ]);
    if (outcome === "still running") {
      changed.kill("SIGTERM");
      await changed.exited;
    }
    expect(outcome).toBe(1);
    const said = await new Response(changed.stderr).text();
    // One line, naming the cause and the two ways out.
    expect(said.trim().split("\n")).toHaveLength(1);
    for (const phrase of [
      "signed under another descriptor",
      "P2PARTY_STORE_RETENTION_WINDOWS",
      "restore the setting",
      "new P2PARTY_STORE_DB",
      "new P2PARTY_STORE_KEY_FILE",
    ])
      expect(said).toContain(phrase);

    // Restoring the setting is enough to serve the chain again.
    await launch(retention);
  }, 90_000);

  test("the entrypoint refuses a retention below what clients read back", async () => {
    const directory = join(root, "retention-short");
    mkdirSync(directory, { recursive: true });
    const child = spawnStore({
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_PORT: String(freePort()),
      P2PARTY_STORE_DB: join(directory, "store.sqlite"),
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
      P2PARTY_STORE_RETENTION_WINDOWS: String(
        PROTOTYPE_STORE_MIN_RETENTION_WINDOWS - 1,
      ),
    });
    const outcome = await Promise.race([
      child.exited,
      Bun.sleep(20_000).then(() => "still running" as const),
    ]);
    if (outcome === "still running") {
      child.kill("SIGTERM");
      await child.exited;
    }
    expect(outcome).toBe(1);
    expect(await new Response(child.stderr).text()).toContain(
      "retentionWindows must be an integer from",
    );
  }, 30_000);

  test("the start-up line states the descriptor's validity and the instant it ends", async () => {
    const directory = join(root, "validity");
    mkdirSync(directory, { recursive: true });
    const chainStart = ingressWindow(
      PROTOTYPE_DELIVERY_PROFILE_V0.deliveryWindowMs,
      BigInt(Date.now()),
    );
    const child = spawnStore({
      P2PARTY_STORE_PROTOTYPE: "1",
      P2PARTY_STORE_OPEN_ALLOCATION: "1",
      P2PARTY_STORE_PORT: String(freePort()),
      P2PARTY_STORE_DB: join(directory, "store.sqlite"),
      P2PARTY_STORE_KEY_FILE: join(directory, "store.key"),
      P2PARTY_STORE_CHAIN_START: String(chainStart),
    });
    let said = "";
    try {
      // Read until the line is in, or the process has gone: no timed wait.
      const reader = child.stdout.getReader();
      const decoder = new TextDecoder();
      while (!/listening on[^\n]*\n/.test(said)) {
        const { value, done } = await reader.read();
        if (done) break;
        said += decoder.decode(value);
      }
      reader.releaseLock();
    } finally {
      child.kill("SIGTERM");
      await child.exited;
    }
    const line = said.split("\n").find((text) => text.includes("listening on"));
    expect(line).toContain(
      `descriptorValidityMs=${String(PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS)}`,
    );
    // Anchored a minute before the chain start, as the descriptor is.
    const notAfterUnixMs =
      chainStart * PROTOTYPE_DELIVERY_PROFILE_V0.deliveryWindowMs -
      60_000n +
      PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS;
    expect(line).toContain(
      `descriptorNotAfter=${new Date(Number(notAfterUnixMs)).toISOString()}`,
    );
    expect(PROTOTYPE_STORE_DESCRIPTOR_VALIDITY_MS).toBe(30n * 86_400_000n);
  }, 30_000);
});
