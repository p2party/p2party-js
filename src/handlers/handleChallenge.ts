import {
  readSigningIdentityId,
  requireAllowedSigningSuite,
} from "../contactIdentity";
import {
  getContactSignatureProvider,
  signContactDigest,
} from "../cryptography/contactSignature";
import { hexToUint8Array, uint8ArrayToHex } from "../utils/uint8array";
import { sign } from "../cryptography/ed25519";
import { SIGNALING_PROTOCOL_VERSION } from "../utils/constants";
import type { KeyPair } from "../reducers/keyPairSlice";
import type { WebSocketMessageChallengeResponse } from "../utils/interfaces";

/** Sign the nonce for the WebSocket the client actually opened. */
export const handleChallenge = async (
  keyPair: KeyPair,
  socketUrl: string,
  challenge: string,
): Promise<WebSocketMessageChallengeResponse> => {
  if (!/^[0-9a-f]{64}$/.test(challenge)) throw new Error("Invalid challenge");
  const host = new URL(socketUrl).host.toLowerCase();
  const prefix = new TextEncoder().encode(
    `p2party-signaling-auth-v2\0${host}\0`,
  );
  const message = new Uint8Array(prefix.length + 32);
  message.set(prefix);
  message.set(hexToUint8Array(challenge), prefix.length);
  return {
    type: "challenge",
    publicKey: keyPair.publicKey,
    challenge,
    signature: await signSignalingProof(keyPair, message),
    protocolVersion: SIGNALING_PROTOCOL_VERSION,
  };
};

/** Both login and a grant bind a distinct domain to the current account key. */
export const signSignalingProof = async (
  keyPair: KeyPair,
  message: Uint8Array<ArrayBuffer>,
): Promise<string> => {
  const identity = readSigningIdentityId(keyPair.publicKey);
  if (!identity) throw new Error("Invalid signing identity");
  requireAllowedSigningSuite(identity.credential?.suite ?? "Ed25519");
  const secretKey = hexToUint8Array(keyPair.secretKey);
  try {
    const signature = identity.credential
      ? await signContactDigest(
          "login",
          { ...identity.credential, seed: secretKey },
          new Uint8Array(await crypto.subtle.digest("SHA-512", message)),
          await getContactSignatureProvider(),
        )
      : await sign(message, secretKey);
    return uint8ArrayToHex(signature);
  } finally {
    secretKey.fill(0);
  }
};
