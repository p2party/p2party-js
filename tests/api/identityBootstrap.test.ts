import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { configureStore } from "@reduxjs/toolkit";

import { DISCARDED_IDENTITY_STORAGE_KEYS } from "../../src/utils/constants";

// The library never adopts an identity from localStorage. An earlier version
// kept the Ed25519 key pair there in plaintext and, with no identity stored
// in IndexedDB, a connect made that pair this device's identity: anything able
// to write this origin's localStorage chose a new profile's identity key. A
// leftover `secretKey` item is removed when the SDK starts.

const items = new Map<string, string>();
const storageBefore = Object.getOwnPropertyDescriptor(
  globalThis,
  "localStorage",
);
Object.defineProperty(globalThis, "localStorage", {
  configurable: true,
  writable: true,
  value: {
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => {
      items.set(key, String(value));
    },
    removeItem: (key: string) => {
      items.delete(key);
    },
    clear: () => items.clear(),
    key: (index: number) => [...items.keys()][index] ?? null,
    get length() {
      return items.size;
    },
  } as Storage,
});

// A canonical key pair an attacker planted (any 64-byte secret is canonical).
const PLANTED_PUBLIC_KEY = "a1".repeat(32);
const PLANTED_SECRET_KEY = "b2".repeat(64);

type KeyPairSlice = typeof import("../../src/reducers/keyPairSlice");
let restore: () => void = () => undefined;
let stored: Array<{ pub: ArrayBuffer; secret: ArrayBuffer }> = [];

beforeAll(async () => {
  await import("../../src/store");
  const dbApi = await import("../../src/db/api");
  // The identity store is empty, and records what is written to it.
  const spies = [
    spyOn(dbApi, "getIdentityEd25519").mockImplementation(
      async () => undefined,
    ),
    spyOn(dbApi, "setIdentityEd25519").mockImplementation(async (identity) => {
      stored.push({
        pub: identity.pub.slice(0),
        secret: identity.secret.slice(0),
      });
      return 1n;
    }),
    spyOn(dbApi, "setIdentityDerivation").mockImplementation(
      async () => undefined,
    ),
    spyOn(dbApi, "getIdentityX25519").mockImplementation(async () => undefined),
    spyOn(dbApi, "setIdentityX25519").mockImplementation(async () => undefined),
  ];
  restore = () => {
    for (const spy of spies) spy.mockRestore();
  };
});

afterAll(() => {
  restore();
  if (storageBefore)
    Object.defineProperty(globalThis, "localStorage", storageBefore);
  else delete (globalThis as { localStorage?: unknown }).localStorage;
});

let startups = 0;
/** A start of the SDK: a fresh instance of the identity slice's module. */
const startSdk = async (): Promise<KeyPairSlice> => {
  startups += 1;
  return (await import(
    `../../src/reducers/keyPairSlice.ts?bootstrap=${String(startups)}`
  )) as KeyPairSlice;
};

/** A socket that never opens: its close ends the connect attempt. */
class ClosingWebSocket {
  binaryType = "blob";
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  constructor() {
    setTimeout(() => {
      this.readyState = 3;
      this.onclose?.({ code: 1006, reason: "" });
    }, 0);
  }
  send(): void {}
  close(): void {
    this.readyState = 3;
  }
}

describe("the identity is never taken from localStorage", () => {
  test("a start removes a leftover secretKey and reads only the public key", async () => {
    items.clear();
    items.set("publicKey", PLANTED_PUBLIC_KEY);
    items.set("secretKey", PLANTED_SECRET_KEY);

    const started = await startSdk();
    const state = started.default(undefined, { type: "test/start" });

    expect(DISCARDED_IDENTITY_STORAGE_KEYS).toContain("secretKey");
    expect(items.has("secretKey")).toBe(false);
    expect(state.secretKey).toBe("");
    expect(state.publicKey).toBe(PLANTED_PUBLIC_KEY);
  });

  test("connecting with an empty identity store creates a fresh identity", async () => {
    items.clear();
    items.set("publicKey", PLANTED_PUBLIC_KEY);
    items.set("secretKey", PLANTED_SECRET_KEY);
    stored = [];

    // The SDK starts with the planted pair in localStorage...
    const started = await startSdk();
    expect(items.has("secretKey")).toBe(false);
    const { default: signalingServerReducer } =
      await import("../../src/reducers/signalingServerSlice");
    const { default: signalingServerApi } =
      await import("../../src/api/signalingServerApi");
    const store = configureStore({
      reducer: {
        keyPair: started.default,
        signalingServer: signalingServerReducer,
        rooms: () => [],
        [signalingServerApi.reducerPath]: signalingServerApi.reducer,
      },
      middleware: (getDefaultMiddleware) =>
        getDefaultMiddleware({
          serializableCheck: false,
          immutableCheck: false,
        }).concat(signalingServerApi.middleware),
      enhancers: (defaults) => defaults({ autoBatch: { type: "tick" } }),
    });
    expect(
      (store.getState() as { keyPair: { publicKey: string } }).keyPair
        .publicKey,
    ).toBe(PLANTED_PUBLIC_KEY);
    // ...and the planted secret is put back before the connect, as a script
    // that can write this origin's localStorage could do at any time.
    items.set("secretKey", PLANTED_SECRET_KEY);

    const webSocketBefore = globalThis.WebSocket;
    globalThis.WebSocket = ClosingWebSocket as unknown as typeof WebSocket;
    try {
      const attempt = store.dispatch(
        signalingServerApi.endpoints.connectWebSocket.initiate(
          "ws://127.0.0.1:5899/ws",
          { track: false },
        ) as never,
      ) as unknown as { unwrap: () => Promise<unknown> };
      await attempt.unwrap();
    } finally {
      globalThis.WebSocket = webSocketBefore;
    }

    // One identity was written, and it is not the planted one.
    expect(stored).toHaveLength(1);
    const created = Buffer.from(stored[0].pub).toString("hex");
    expect(created).toMatch(/^[0-9a-f]{64}$/);
    expect(created).not.toBe(PLANTED_PUBLIC_KEY);
    expect(Buffer.from(stored[0].secret).toString("hex")).not.toBe(
      PLANTED_SECRET_KEY,
    );
    expect(
      (store.getState() as { keyPair: { publicKey: string } }).keyPair
        .publicKey,
    ).toBe(created);
    // The next start removes the planted secret again.
    await startSdk();
    expect(items.has("secretKey")).toBe(false);
  });
});
