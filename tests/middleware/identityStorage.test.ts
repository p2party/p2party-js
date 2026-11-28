import { afterEach, beforeAll, describe, expect, test } from "bun:test";
import { configureStore } from "@reduxjs/toolkit";

import { DISCARDED_IDENTITY_STORAGE_KEYS } from "../../src/utils/constants";

// What the SDK keeps in localStorage about the identity, and what it no longer
// keeps. The peer id and the public key are read back when the SDK starts.
// The last signaling login's nonce, signature and the server's id for it were
// written and never read back: every socket proves possession afresh. They
// are not written, and a value an earlier version left is removed at start.

/** A localStorage that holds what it is given, installed for one test. */
const installStorage = (initial: Record<string, string> = {}) => {
  const items = new Map(Object.entries(initial));
  const storage = {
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
  } as Storage;
  const before = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    writable: true,
    value: storage,
  });
  restores.push(() => {
    if (before) Object.defineProperty(globalThis, "localStorage", before);
    else delete (globalThis as { localStorage?: unknown }).localStorage;
  });
  return items;
};

const restores: (() => void)[] = [];
afterEach(() => {
  while (restores.length > 0) restores.pop()!();
});

const PEER_ID = "00000000-0000-4000-8000-0000000000f7";
const PUBLIC_KEY = "f7".repeat(32);
const CHALLENGE = "f8".repeat(32);
const SIGNATURE = "f9".repeat(64);
const CHALLENGE_ID = "00000000-0000-4000-8000-0000000000fa";

type KeyPairSlice = typeof import("../../src/reducers/keyPairSlice");
let keyPairSlice: KeyPairSlice;
let keyPairListenerMiddleware: (typeof import("../../src/middleware/keyPairListenerMiddleware"))["default"];
let signalingServerReducer: (typeof import("../../src/reducers/signalingServerSlice"))["default"];

beforeAll(async () => {
  installStorage();
  // The store/API module cycle resolves only when entered through the store.
  await import("../../src/store");
  keyPairSlice = await import("../../src/reducers/keyPairSlice");
  ({ default: keyPairListenerMiddleware } =
    await import("../../src/middleware/keyPairListenerMiddleware"));
  ({ default: signalingServerReducer } =
    await import("../../src/reducers/signalingServerSlice"));
  restores.pop()!();
});

let startups = 0;
/** A start of the SDK: a fresh instance of the identity slice's module. */
const startSdk = async (): Promise<KeyPairSlice> => {
  startups += 1;
  return (await import(
    `../../src/reducers/keyPairSlice.ts?startup=${String(startups)}`
  )) as KeyPairSlice;
};

describe("the identity's localStorage keys", () => {
  test("a socket's login proof is not written, and its peer id is", async () => {
    const items = installStorage();
    const store = configureStore({
      reducer: {
        keyPair: keyPairSlice.default,
        signalingServer: signalingServerReducer,
        rooms: () => [],
      },
      middleware: (getDefaultMiddleware) =>
        getDefaultMiddleware().concat(keyPairListenerMiddleware.middleware),
      enhancers: (defaults) => defaults({ autoBatch: { type: "tick" } }),
    });

    store.dispatch(
      keyPairSlice.setPeerData({
        peerId: PEER_ID,
        challenge: CHALLENGE,
        signature: SIGNATURE,
      }),
    );
    store.dispatch(keyPairSlice.setChallengeId({ challengeId: CHALLENGE_ID }));
    // The listener's effects run after the dispatch returns.
    await new Promise((resolve) => setImmediate(resolve));

    // The proof is in memory, where the current socket uses it...
    expect(store.getState().keyPair).toMatchObject({
      peerId: PEER_ID,
      challenge: CHALLENGE,
      signature: SIGNATURE,
      challengeId: CHALLENGE_ID,
    });
    // ...and the only one of them on disk is the peer id.
    expect(Object.fromEntries(items)).toEqual({ peerId: PEER_ID });
  });

  test("a start removes a stored login proof, does not read it, and reads the rest", async () => {
    const items = installStorage({
      peerId: PEER_ID,
      publicKey: PUBLIC_KEY,
      challenge: CHALLENGE,
      signature: SIGNATURE,
      challengeId: CHALLENGE_ID,
    });

    const started = await startSdk();
    const state = started.default(undefined, { type: "test/start" });

    expect(state).toEqual({
      peerId: PEER_ID,
      publicKey: PUBLIC_KEY,
      secretKey: "",
      challengeId: "",
      challenge: "",
      signature: "",
    });
    for (const key of DISCARDED_IDENTITY_STORAGE_KEYS)
      expect(items.has(key)).toBe(false);
    expect(Object.fromEntries(items)).toEqual({
      peerId: PEER_ID,
      publicKey: PUBLIC_KEY,
    });
  });
});
