import { readFileSync } from "node:fs";
import { configureRoom } from "../../../src/room/environment";
import { testContactProvider } from "./contactProvider";
import pilot from "../fixtures/rendezvous-pilot.json";
import profiles from "../fixtures/blind-rendezvous-profiles.json";

/** The SDK's own libcrypto.wasm, as the site serves its vendored copy. */
export const wasmBinary = readFileSync(
  new URL("../../../src/cryptography/libcrypto.wasm", import.meta.url),
);

configureRoom({
  loadWasmBinary: async () => wasmBinary.buffer.slice(0) as ArrayBuffer,
  contactSignatureProvider: async () => testContactProvider,
  pilot,
  blindRendezvous: {
    profiles,
    load: () => Promise.reject(new Error("No blind-discovery module in tests")),
  },
});
