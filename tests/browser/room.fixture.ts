/**
 * The browser bundle of the room harness (tests/browser/roomHarness.mjs).
 *
 * It runs `p2party/room` from the sources with the SDK's own libcrypto.wasm,
 * served next to the bundle, and the test contact signer (./contactProvider)
 * in place of the application's native ML-DSA and SLH-DSA. Its keys and
 * signatures have the real suites' widths. The room uses the SDK's real
 * per-recipient envelopes unless a page passes the test stand-in.
 */
import { configureRoom } from "../../packages/rooms/src/index";
import { browserContactProvider } from "./contactProvider";
import pilot from "../../packages/rooms/tests/fixtures/rendezvous-pilot.json";
import profiles from "../../packages/rooms/tests/fixtures/blind-rendezvous-profiles.json";

export * as session from "../../packages/rooms/src/sdk";
// The envelope module a room takes as `module`: this bundle's namespace has
// the three names it needs, as `p2party/room`'s does.
export {
  createGroupEnvelopes,
  GroupEnvelopeUnknownKey,
  GROUP_ENVELOPE_SUITE,
} from "../../packages/rooms/src/index";
export {
  createDynamicGroup,
  enterThroughDoor,
  DynamicGroupLink,
  encodeGroupFrame,
  memberDigest,
  verifyRollingChain,
  GroupReload,
  takeGroupHandoff,
  memorySeat,
  joinByLink,
  newGroupEntry,
  protectGroupEntry,
  introductionContact,
  readGroupEntry,
  groupEntryLink,
  listenForGuest,
  ROLLING_VERSION,
} from "../../packages/rooms/src/index";
export { fakeGroupEnvelopeModule, newFakeStats } from "../../packages/rooms/tests/support/roomTesting";
// A file receiver on its own, over the origin-private file system
// (roomFiles.browser.mjs).
export {
  FileReceiver,
  FILE_WINDOW,
  ROOM_FILES_DIRECTORY,
  cleanRoomFiles,
  fileStoreId,
} from "../../packages/rooms/src/roomFiles";
export {
  merkleProof,
  packChunk,
  prepareFile,
} from "../../packages/rooms/src/roomContent";
export { createRollingSigner } from "../../packages/rooms/src/rollingGroupKeys";

/** Configure the room for this page. The WASM is fetched once, from the
 * harness server, and each caller receives its own copy. With `discovery`,
 * the harness serves the blind-discovery module built from
 * examples/browser-rendezvous (`/discovery.mjs`), and a room's private
 * introductions run through the stores the harness routes to a local
 * p2party-server. */
export function setup(wasmPath = "/libcrypto.wasm", discovery = false): void {
  let wasm: Promise<ArrayBuffer> | undefined;
  const bytes = async () => {
    wasm ??= fetch(wasmPath).then((response) => {
      if (!response.ok) throw new Error("The harness served no WASM.");
      return response.arrayBuffer();
    });
    return (await wasm).slice(0);
  };
  configureRoom({
    loadWasmBinary: bytes,
    contactSignatureProvider: async () => browserContactProvider,
    pilot,
    blindRendezvous: {
      profiles,
      load: async () => {
        if (!discovery)
          throw new Error("No blind-discovery module in this harness.");
        const path = "/discovery.mjs";
        return {
          module: await import(/* @vite-ignore */ path),
          wasm: await bytes(),
        };
      },
    },
  });
}
