import { describe, expect, test } from "bun:test";

import {
  WORKER_START_FAILED,
  createDatabaseClient,
  type DatabaseWorkerPort,
} from "../../src/db/api";
import { DatabaseWorkerError } from "../../src/db/dbErrors";

// A worker that records what it is sent and never answers, so a test decides
// when (and whether) it fails.
const fakeWorker = () => {
  const posted: unknown[] = [];
  const port: DatabaseWorkerPort = {
    postMessage: (message) => {
      posted.push(message);
    },
    onmessage: null,
    onerror: null,
    onmessageerror: null,
  };
  return { port, posted };
};

describe("database client after the worker fails", () => {
  test("a pending call rejects with DatabaseWorkerError when the worker fails", async () => {
    const { port, posted } = fakeWorker();
    const client = createDatabaseClient(port, true);
    const call = client.call("getIdentityDerivation", []);
    expect(posted).toHaveLength(1);
    port.onerror!({ message: "injected crash" } as ErrorEvent);
    await expect(call).rejects.toBeInstanceOf(DatabaseWorkerError);
  });

  test("calls after a worker crash reject at once", async () => {
    const { port, posted } = fakeWorker();
    const client = createDatabaseClient(port, true);
    port.onerror!({ message: "injected crash" } as ErrorEvent);
    // Nothing is posted to the dead worker; the call does not hang.
    const later = client.call("getIdentityDerivation", []);
    expect(posted).toHaveLength(0);
    await expect(later).rejects.toBeInstanceOf(DatabaseWorkerError);
    await expect(later).rejects.toThrow("injected crash");
  });

  test("a worker that cannot start names the likely Content-Security-Policy, with the error event as its cause", async () => {
    const { port } = fakeWorker();
    const client = createDatabaseClient(port, true);
    const call = client.call("getIdentityDerivation", []);
    // What a browser fires when it refuses the worker's blob: URL: a plain
    // error event, with no message.
    const refused = new Event("error") as ErrorEvent;
    port.onerror!(refused);
    const error = (await call.catch((reason: unknown) => reason)) as Error;
    expect(error).toBeInstanceOf(DatabaseWorkerError);
    expect(error.message).toBe(WORKER_START_FAILED);
    expect(error.message).toContain("worker-src blob:");
    expect(error.cause).toBe(refused);
    await expect(client.call("getIdentityDerivation", [])).rejects.toBe(error);
  });

  test("a worker that has answered is not said to have failed to start", async () => {
    const { port } = fakeWorker();
    const client = createDatabaseClient(port, true);
    const first = client.call("getIdentityDerivation", []);
    port.onmessage!({ data: { id: 1, result: "mnemonic" } } as MessageEvent);
    expect(await first).toBe("mnemonic");
    const second = client.call("getIdentityDerivation", []);
    port.onerror!(new Event("error") as ErrorEvent);
    await expect(second).rejects.toThrow(
      "p2party: the database worker failed: unknown error",
    );
  });

  test("an unreadable reply fails the pending calls but not later ones", async () => {
    const { port, posted } = fakeWorker();
    const client = createDatabaseClient(port, true);
    const pending = client.call("getIdentityDerivation", []);
    port.onmessageerror!({} as MessageEvent);
    await expect(pending).rejects.toBeInstanceOf(DatabaseWorkerError);
    const later = client.call("getIdentityDerivation", []);
    expect(posted).toHaveLength(2);
    port.onmessage!({ data: { id: 2, result: "mnemonic" } } as MessageEvent);
    expect(await later).toBe("mnemonic");
  });
});
