import { afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";

import { loadTestModule } from "../../src/cryptography/testModule";
import { newKeyPair } from "../../src/cryptography/ed25519";
import { x25519Keypair } from "../../src/cryptography/x25519";
import { crossSignIdentityX25519 } from "../../src/cryptography/identityCrossSig";
import { wipeRatchet } from "../../src/cryptography/ratchet";
import { performHandshakeCore } from "../../src/handlers/handshakeCore";
import {
  HandshakeFailure,
  classifyHandshakeFailure,
  isTerminalHandshakeFailure,
} from "../../src/handlers/handshakeFailure";
import { uint8ArrayToHex } from "../../src/utils/uint8array";
import { isIdentityInitiator } from "../../src/utils/identityRole";

import type { LibCrypto } from "../../src/cryptography/libcrypto";
import type { IRTCPeerConnection } from "../../src/api/webrtc/interfaces";
import type { HandshakeTransport } from "../../src/handlers/handshakeCore";

// The signaling-time checks (blacklist, address book) run on the server's word
// about who a peer is, and on whatever the policy was at that moment. The one
// check that runs on a key the peer has PROVEN is the membership lookup
// runHandshake makes after the handshake core verified the peer's Ed25519
// cross-signature: a blocked key, or a key outside the address book in a room
// that admits only known addresses, is refused there even though the
// signaling-time check let it through. Here the remote side is the real
// handshake core over the real inbox, so the lookup is reached only by a peer
// that authenticated.

// runHandshake's module reaches the Redux store, whose identity slice reads
// localStorage at module initialization.
const localStorageMemory: Record<string, string> = {};
(globalThis as unknown as { localStorage?: Storage }).localStorage ??= {
  getItem: (key: string) =>
    key in localStorageMemory ? localStorageMemory[key] : null,
  setItem: (key: string, value: string) => {
    localStorageMemory[key] = String(value);
  },
  removeItem: (key: string) => {
    delete localStorageMemory[key];
  },
  clear: () => {
    for (const key of Object.keys(localStorageMemory))
      delete localStorageMemory[key];
  },
  key: () => null,
  length: 0,
} as Storage;

const ROOM_ID = "00000000-0000-4000-8000-0000000000a1";
const PEER_ID = "00000000-0000-4000-8000-0000000000a2";
const PQ_MODE = "hybrid-mlkem768";

type Handshake = typeof import("../../src/handlers/handleHandshake");
type RatchetGate = typeof import("../../src/handlers/ratchetGate");
type RatchetPersist = typeof import("../../src/handlers/ratchetPersist");
type DbApi = typeof import("../../src/db/api");
type Store = (typeof import("../../src/store"))["store"];

let module: LibCrypto;
let handshake: Handshake;
let gate: RatchetGate;
let persist: RatchetPersist;
let dbApi: DbApi;
let store: Store;

beforeAll(async () => {
  module = await loadTestModule();
  ({ store } = await import("../../src/store"));
  handshake = await import("../../src/handlers/handleHandshake");
  gate = await import("../../src/handlers/ratchetGate");
  persist = await import("../../src/handlers/ratchetPersist");
  dbApi = await import("../../src/db/api");
});

const restores: (() => void)[] = [];
afterEach(() => {
  while (restores.length > 0) restores.pop()!();
});

interface Identity {
  ed25519Public: Uint8Array;
  x25519: { publicKey: Uint8Array; secretKey: Uint8Array };
  crossSignature: Uint8Array;
}

const newIdentity = async (): Promise<Identity> => {
  const ed25519 = await newKeyPair(module);
  const x25519 = x25519Keypair(module);
  const crossSignature = await crossSignIdentityX25519(
    x25519.publicKey,
    ed25519.secretKey,
    module,
  );
  return { ed25519Public: ed25519.publicKey, x25519, crossSignature };
};

const copy = (bytes: Uint8Array): ArrayBuffer => bytes.slice().buffer;

const fingerprint = (hexByte: string): string =>
  Array<string>(32).fill(hexByte).join(":");

/** One SDP per side, with the sha-256 fingerprint the handshake binds. */
const fingerprintSdp = (hexByte: string): string =>
  `v=0\r\na=fingerprint:sha-256 ${fingerprint(hexByte)}\r\n`;

/**
 * Run the local side's runHandshake against a remote peer that is the real
 * handshake core, with `membership` as what the durable policy says about the
 * key the remote proved, in a room with `onlyConnectWithKnownAddresses`.
 */
const handshakeWith = async (
  membership: { known: boolean; blocked: boolean },
  onlyConnectWithKnownAddresses: boolean,
) => {
  const local = await newIdentity();
  const remote = await newIdentity();
  const localKey = uint8ArrayToHex(local.ed25519Public);
  const remoteKey = uint8ArrayToHex(remote.ed25519Public);
  const amInitiator = isIdentityInitiator(localKey, remoteKey);

  // What runHandshake reads from the store: its own identity and the room.
  const realState = store.getState();
  const getState = spyOn(store, "getState").mockImplementation(
    () =>
      ({
        ...realState,
        keyPair: { ...realState.keyPair, publicKey: localKey },
        rooms: [{ id: ROOM_ID, onlyConnectWithKnownAddresses }],
      }) as never,
  );
  restores.push(() => getState.mockRestore());
  const identity = spyOn(dbApi, "getIdentityX25519").mockImplementation(
    async () => ({
      pub: copy(local.x25519.publicKey),
      secret: copy(local.x25519.secretKey),
      crossSig: copy(local.crossSignature),
    }),
  );
  restores.push(() => identity.mockRestore());
  const recorded: [string, string][] = [];
  const record = spyOn(dbApi, "recordAuthenticatedPeer").mockImplementation(
    async (peerId: string, peerPublicKey: string) => {
      recorded.push([peerId, peerPublicKey]);
      return membership;
    },
  );
  restores.push(() => record.mockRestore());

  // The local inbox: frames runHandshake sends go to the remote's queue, and
  // the remote's frames are delivered the way the main channel delivers them.
  const toRemote: Uint8Array[] = [];
  const remoteWaiters: ((frame: Uint8Array) => void)[] = [];
  const handshakeLease = handshake.setHandshakeChannel(
    ROOM_ID,
    PEER_ID,
    {
      send: (framed: ArrayBuffer | Uint8Array) => {
        // Strip the frame-type tag, as the remote's main channel does.
        const payload = new Uint8Array(
          framed instanceof Uint8Array ? framed : new Uint8Array(framed),
        ).slice(1);
        const waiter = remoteWaiters.shift();
        if (waiter) waiter(payload);
        else toRemote.push(payload);
      },
    },
    PQ_MODE,
    amInitiator,
  );
  const remoteTransport: HandshakeTransport = {
    send: (bytes) => {
      handshake.deliverHandshakeFrame(ROOM_ID, PEER_ID, bytes, handshakeLease);
    },
    recv: () =>
      toRemote.length > 0
        ? Promise.resolve(toRemote.shift()!)
        : new Promise((resolve) => remoteWaiters.push(resolve)),
  };

  const gateLease = gate.resetRatchetGate(ROOM_ID, PEER_ID);
  const epc = {
    roomId: ROOM_ID,
    withPeerId: PEER_ID,
    withPeerPublicKey: remoteKey,
    localDescription: { type: "offer", sdp: fingerprintSdp("11") },
    remoteDescription: { type: "answer", sdp: fingerprintSdp("aa") },
    // The live certificates are the ones the SDPs declare.
    getStats: async () =>
      new Map([
        [
          "T",
          {
            type: "transport",
            localCertificateId: "LC",
            remoteCertificateId: "RC",
          },
        ],
        ["LC", { type: "certificate", fingerprint: fingerprint("11") }],
        ["RC", { type: "certificate", fingerprint: fingerprint("aa") }],
      ]),
  } as unknown as IRTCPeerConnection;
  restores.push(() => {
    if (epc.ratchetState) wipeRatchet(epc.ratchetState);
    epc.ratchetState = undefined;
    epc.pqHealingState?.destroy();
    epc.pqHealingState = undefined;
    persist.releaseRatchetGeneration(epc, ROOM_ID);
    gate.resetRatchetGate(ROOM_ID, PEER_ID);
  });

  const channelInput = new Uint8Array(160).fill(0x2a);
  // The remote's own run; it is not awaited, a refused peer is not answered.
  void performHandshakeCore(
    remoteTransport,
    {
      mode: "nopin",
      pqMode: PQ_MODE,
      pin: null,
      channelInput,
      amInitiator: !amInitiator,
      idSelfSec: remote.x25519.secretKey,
      selfIdentityX25519Pub: remote.x25519.publicKey,
      selfIdentityCrossSignature: remote.crossSignature,
      peerIdentityEd25519Pub: local.ed25519Public,
    },
    module,
  ).catch(() => undefined);

  const outcome = await handshake
    .runHandshake(
      epc,
      ROOM_ID,
      "nopin",
      PQ_MODE,
      null,
      channelInput,
      module,
      handshakeLease,
      gateLease,
    )
    .then(
      () => ({ error: undefined }),
      (error: unknown) => ({ error }),
    );
  // Whatever waits on the edge's gate (a send, a receipt replay).
  const gateOutcome = await gate.getRatchetGate(ROOM_ID, PEER_ID).then(
    () => "open",
    () => "rejected",
  );
  return { epc, remoteKey, recorded, error: outcome.error, gateOutcome };
};

const expectRefused = (
  result: Awaited<ReturnType<typeof handshakeWith>>,
): void => {
  // The membership lookup ran on the key the remote proved...
  expect(result.recorded).toEqual([[PEER_ID, result.remoteKey]]);
  // ...and refused it with the typed policy failure, which the channel owner
  // treats as terminal: the edge is torn down and never re-dialled
  // (handshakeFailureRetire.test.ts).
  expect(result.error).toBeInstanceOf(HandshakeFailure);
  const failure = result.error as HandshakeFailure;
  expect(failure.reason).toBe("policy");
  expect(failure.message).toBe(
    "Authenticated identity is refused by this room",
  );
  const classified = classifyHandshakeFailure(failure, {
    handshakeStarted: true,
    pinRoom: false,
  });
  expect(isTerminalHandshakeFailure(classified.reason)).toBe(true);
  // Nothing was installed on the edge, and everything waiting on it is
  // refused: no message is sealed or opened for this peer.
  expect(result.epc.ratchetState).toBeUndefined();
  expect(result.epc.pqHealingState).toBeUndefined();
  expect(result.gateOutcome).toBe("rejected");
  expect(gate.isRatchetGateOpen(ROOM_ID, PEER_ID)).toBe(false);
};

describe("the handshake applies the room's membership policy to the proven key", () => {
  test("a blocked key is refused after it authenticates", async () => {
    expectRefused(await handshakeWith({ known: true, blocked: true }, false));
  });

  test("a key outside the address book is refused in a known-addresses room", async () => {
    expectRefused(await handshakeWith({ known: false, blocked: false }, true));
  });

  test("a key outside the address book is accepted in an open room", async () => {
    const result = await handshakeWith({ known: false, blocked: false }, false);
    expect(result.recorded).toEqual([[PEER_ID, result.remoteKey]]);
    expect(result.error).toBeUndefined();
    expect(result.epc.ratchetState).toBeDefined();
    expect(result.epc.pqHealingState).toBeDefined();
    expect(result.gateOutcome).toBe("open");
  });
});
