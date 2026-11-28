import { describe, expect, test } from "bun:test";

import { handleChallenge } from "../../src/handlers/handleChallenge";
import { verify } from "../../src/cryptography/ed25519";
import { SIGNALING_PROTOCOL_VERSION } from "../../src/utils/constants";
import { hexToUint8Array } from "../../src/utils/uint8array";

import type { KeyPair } from "../../src/reducers/keyPairSlice";

// The signaling login signs exactly
//   "p2party-signaling-auth-v2" 0x00 <host of the socket URL, lower case> 0x00
//   <the 32 nonce bytes>
// where the host includes a non-default port. The server rebuilds the same
// bytes from its own SIGNALING_HOST, so any other byte here fails every login.
//
// The vectors below were computed outside this code base: the messages byte by
// byte, the signatures with Node's own Ed25519 (node:crypto) from the seed.

const SEED = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";
const PUBLIC_KEY =
  "755c4cb9256ca7cdc4acfdc6cfeeda849017e5b9f9514e99191bd67e0b0d4276";
const NONCE =
  "f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8d7d6d5d4d3d2d1";

const keyPair: KeyPair = {
  peerId: "",
  challengeId: "",
  publicKey: PUBLIC_KEY,
  // libsodium's 64-byte secret key: the seed, then the public key.
  secretKey: SEED + PUBLIC_KEY,
  challenge: "",
  signature: "",
};

/** "p2party-signaling-auth-v2\0signal.example.org\0" ‖ NONCE */
const DEFAULT_PORT_MESSAGE =
  "703270617274792d7369676e616c696e672d617574682d7632007369676e616c2e6578616d706c652e6f726700" +
  NONCE;
const DEFAULT_PORT_SIGNATURE =
  "abcf57b5d41ee53eb6482d777cb829056e0a0f973410ef39da203775ffa9b49aae8360908e54bccce09a908d221e8babd3fbb5c71a8724f01109b78ef186e008";

/** "p2party-signaling-auth-v2\0127.0.0.1:5811\0" ‖ NONCE */
const PORT_MESSAGE =
  "703270617274792d7369676e616c696e672d617574682d7632003132372e302e302e313a3538313100" +
  NONCE;
const PORT_SIGNATURE =
  "0740e662adcf81586708c39f45deeb45117933bd2fa0a3513ad85f2c53f40ff5ca5ed797c9682c29522f5527398b0190b1f67a94078f491074cf705ac315c30a";

/** The same login without the port: "...\0127.0.0.1\0" ‖ NONCE */
const PORTLESS_MESSAGE =
  "703270617274792d7369676e616c696e672d617574682d7632003132372e302e302e3100" +
  NONCE;

const verifies = async (messageHex: string, signatureHex: string) =>
  verify(
    hexToUint8Array(messageHex),
    hexToUint8Array(signatureHex),
    hexToUint8Array(PUBLIC_KEY),
  );

describe("the signaling login message", () => {
  test("a default-port URL signs the bare host", async () => {
    for (const url of [
      "wss://signal.example.org/ws",
      // The default port is not part of URL.host, written or not.
      "wss://signal.example.org:443/ws",
    ]) {
      const response = await handleChallenge(keyPair, url, NONCE);
      expect(response).toEqual({
        type: "challenge",
        publicKey: PUBLIC_KEY,
        challenge: NONCE,
        signature: DEFAULT_PORT_SIGNATURE,
        protocolVersion: SIGNALING_PROTOCOL_VERSION,
      });
    }
    expect(await verifies(DEFAULT_PORT_MESSAGE, DEFAULT_PORT_SIGNATURE)).toBe(
      true,
    );
  });

  test("a non-default port is part of what is signed", async () => {
    const response = await handleChallenge(
      keyPair,
      "ws://127.0.0.1:5811/ws",
      NONCE,
    );
    expect(response.signature).toBe(PORT_SIGNATURE);
    expect(await verifies(PORT_MESSAGE, response.signature)).toBe(true);
    expect(await verifies(PORTLESS_MESSAGE, response.signature)).toBe(false);
  });

  test("an upper-case host is signed in lower case", async () => {
    const response = await handleChallenge(
      keyPair,
      "wss://SIGNAL.Example.ORG/ws",
      NONCE,
    );
    expect(response.signature).toBe(DEFAULT_PORT_SIGNATURE);
  });

  test("the signature verifies under the identity key over exactly those bytes", async () => {
    const response = await handleChallenge(
      keyPair,
      "wss://signal.example.org/ws",
      NONCE,
    );
    expect(await verifies(DEFAULT_PORT_MESSAGE, response.signature)).toBe(true);
    // One byte more, or one byte different, and it does not.
    expect(
      await verifies(DEFAULT_PORT_MESSAGE + "00", response.signature),
    ).toBe(false);
    expect(
      await verifies(
        DEFAULT_PORT_MESSAGE.replace("7632", "7633"),
        response.signature,
      ),
    ).toBe(false);
  });

  test("a nonce that is not 32 lower-case hex bytes is refused before signing", async () => {
    for (const challenge of [NONCE.toUpperCase(), NONCE.slice(2), ""])
      await expect(
        handleChallenge(keyPair, "wss://signal.example.org/ws", challenge),
      ).rejects.toThrow("Invalid challenge");
  });
});
