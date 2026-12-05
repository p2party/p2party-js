# Peer-hosted rooms: `p2party/room`

`p2party/room` is the room that its members keep. It holds a certified rolling member list, seats that pause on an observed disconnect, per-recipient envelopes, recovery through members and a send window. Doors into a room are carriers: an invitation link, an introduction through hosted or operator stores, a volunteer, or a manual exchange of codes.

The module runs in browsers. It uses `RTCPeerConnection`, `localStorage`, `sessionStorage` and IndexedDB, and it imports nothing from React or from a ledger.

## Configure once

The application supplies what belongs to it. Call `configureRoom` once at startup, before a transport, invitation or introduction is used. The module reads each value when it needs it, so import order does not matter. Later calls merge into the earlier configuration.

```ts
import { configureRoom } from "p2party/room";

configureRoom({
  // The libcrypto.wasm bytes, integrity-checked by the application.
  loadWasmBinary: () => loadSelfHostedWasm(),
  // The native ML-DSA-65 and SLH-DSA-SHA2-192s signer.
  contactSignatureProvider: () => import("./nativeSigner"),
  // The algorithms this release accepts. Defaults to every SDK suite.
  cryptoPolicy: {
    identity: ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s"],
    keyAgreement: ["X25519"],
    pinAuthentication: ["CPace"],
    hybridSuites: ["hybrid-mlkem512", "hybrid-mlkem768", "hybrid-mlkem1024"],
  },
  // The signing algorithm of a fresh member identity. Defaults to the first
  // enabled algorithm.
  signingPreference: async () => "Ed25519",
  // The origin every invitation link names. Defaults to https://p2party.com.
  publicOrigin: "https://p2party.com",
  // The hosted introduction service's published terms.
  pilot,
  // The pinned blind-discovery module, its WASM and its profiles.
  blindRendezvous: {
    profiles,
    load: async () => {
      const [module, wasm] = await Promise.all([
        import("./blind-rendezvous/trial.mjs"),
        fetch(wasmPath, { integrity }).then((r) => r.arrayBuffer()),
      ]);
      return { module, wasm };
    },
  },
});
```

| Value                      | Needed by                                     | Without it                  |
| -------------------------- | --------------------------------------------- | --------------------------- |
| `loadWasmBinary`           | room and volunteer transports                 | they throw                  |
| `contactSignatureProvider` | post-quantum member identities, envelope keys | they throw                  |
| `cryptoPolicy`             | every transport and identity                  | every SDK suite is enabled  |
| `signingPreference`        | a fresh member identity                       | the first enabled algorithm |
| `publicOrigin`             | invitation links and the pasted-link check    | `https://p2party.com`       |
| `pilot`                    | hosted introductions, address lookup defaults | they throw                  |
| `blindRendezvous`          | store introductions and blind chat            | they throw                  |

The signer uses the SDK's `ContactSignatureProvider` interface and its suite registry, `contactSuites`. The SDK has no native ML-DSA or SLH-DSA of its own, so the application provides one.

## What it exports

- **The room:** `createDynamicGroup(options)` returns a `DynamicGroup` that sends texts and files, admits members, elects a new coordinator and reports `DynamicGroupState`. `GroupReload` and `takeGroupHandoff` restore a room after a reload.
- **Invitations:** `rollingInviteLink`, `readRollingInvite`, `rollingReplyText` and `readRollingReply` for the link door; `peerInviteFragment` and `privateGroupInviteFragment` route a pasted link.
- **Introductions:** `newGroupEntry`, `protectGroupEntry`, `groupEntryLink`, `readGroupEntry`, `listenForGuest` and `enterGroup` introduce a member through stores; `bookOperators` and `operatorAccess` through two chosen operators; `createVolunteerRelay` and `createVolunteerEndpoint` through a volunteer.
- **Address lookup:** `selectRoomLookup`, `verifyLookupDirectory`, `signRoomLookup` and `verifyRoomLookup` choose and certify which STUN servers a room may use.
- **Diagnostics:** `connectionAttempt`, `subscribeTimeline` and `timelineReport` record a copyable connection report that names no peer.

The membership, delivery, liveness and envelope records (`rollingGroup*`, `groupEnvelope*`, `dynamicGroup*`) are exported for tests and tools.

## Bundling

Each source module is its own file under `lib/room/`, and the package marks them free of side effects. A bundler can therefore split the room the way it splits the application's code. For example, a page that only parses an invitation does not load the transport. The room imports the store-free session through `p2party/session`, so a page holds one copy of it and one WASM loader.
