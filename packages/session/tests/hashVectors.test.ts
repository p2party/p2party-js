import { describe, expect, test } from "bun:test";

import { fingerprint } from "../src/contactVerifier";
import { buildChannelInput } from "../src/handshakeCore";

// Recorded from the session before its SHA-512 went through `sha512` of
// @p2party/crypto and its channel input through `joinBytes`.
const seq = (length: number, start = 0) =>
  Uint8Array.from({ length }, (_, i) => (start + i * 7) & 0xff);

describe("the session's joins and digests", () => {
  test("the CPace channel input is its parts in order", () => {
    expect(
      buildChannelInput({
        channelId: seq(32, 1),
        ikInitiator: seq(32, 2),
        ikResponder: seq(32, 3),
        fpInitiator: seq(32, 4),
        fpResponder: seq(32, 5),
        pqMode: "hybrid-mlkem1024",
      }).toHex(),
    ).toBe(
      "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4db030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dd050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de03",
    );
  });

  test("a contact key's fingerprint", async () => {
    expect(await fingerprint("SLH-DSA-SHA2-192s", seq(48, 9))).toBe(
      "dddaea7d253639cd2ce19d1cd897c11fa80cda8143a1426e7e01a2f14fe37f2a776d31542e4756e1085f835b6c0a9a82624f97496b40efcf1e062232ea90a5e2",
    );
  });
});
