import { expect, test } from "bun:test";
import {
  isSigningKeyPairHex,
  readSigningIdentityId,
  setAllowedIdentitySigningSuites,
  type ContactSignatureProvider,
} from "../src/contactIdentity";
import {
  deriveRecoverableSigningIdentity,
  generateAccountSigningIdentity,
  setContactSignatureProvider,
  verifyContactDigest,
} from "../src/cryptography/contactSignature";
import {
  readIdentityEd25519AtClientBoundary,
  writeIdentityEd25519AtClientBoundary,
} from "../src/db/identityEd25519ClientBoundary";
import { handleChallenge } from "../src/handlers/handleChallenge";
import {
  hexToUint8Array,
  joinBytes,
  uint8ArrayToHex,
} from "../src/utils/uint8array";
import type { IdentityEd25519KeyMaterial } from "../src/db/types";

const words =
  "adapt patrol eternal modify make run common noble salute lecture detail air";
const providerPath = process.env.P2PARTY_CONTACT_PROVIDER;
const challenge = "12".repeat(32);
const socket = "wss://signal.example/ws";

test("rejects disabled contact algorithms before creating or answering a challenge", async () => {
  setAllowedIdentitySigningSuites(["SLH-DSA-SHA2-192s"]);
  try {
    await expect(deriveRecoverableSigningIdentity(words)).rejects.toThrow(
      "disabled",
    );
    await expect(
      handleChallenge(
        {
          publicKey: "01" + "00".repeat(32),
          secretKey: "00".repeat(32),
          peerId: "",
          signature: "",
          challengeId: "",
          challenge: "",
        },
        socket,
        challenge,
      ),
    ).rejects.toThrow("disabled");
  } finally {
    setAllowedIdentitySigningSuites([
      "Ed25519",
      "ML-DSA-65",
      "SLH-DSA-SHA2-192s",
    ]);
  }
});

test.skipIf(!providerPath)(
  "restores a named account, checks the stored seed, and proves its host-bound login with each native signing suite",
  async () => {
    const provider: ContactSignatureProvider = await import(providerPath!);
    let loads = 0;
    setContactSignatureProvider(async () => {
      loads++;
      return provider;
    });
    try {
      for (const suite of ["ML-DSA-65", "SLH-DSA-SHA2-192s"] as const) {
        const account = await deriveRecoverableSigningIdentity(
          words,
          undefined,
          suite,
        );
        const restored = await deriveRecoverableSigningIdentity(
          words,
          undefined,
          suite,
        );
        const id = uint8ArrayToHex(account.publicKey);
        const pin = readSigningIdentityId(id)!.credential!;
        try {
          expect(pin.suite).toBe(suite);
          expect(restored).toEqual(account);
          expect(
            isSigningKeyPairHex(id, uint8ArrayToHex(account.secretKey)),
          ).toBe(true);
          let stored: IdentityEd25519KeyMaterial | undefined;
          await writeIdentityEd25519AtClientBoundary(
            {
              pub: Uint8Array.from(account.publicKey).buffer,
              secret: Uint8Array.from(account.secretKey).buffer,
            },
            (value, transfer) => {
              stored = structuredClone(value, { transfer });
              return 1n;
            },
          );
          const read = await readIdentityEd25519AtClientBoundary(async () => ({
            ...stored,
            recordRevision: 1n,
          }));
          expect(new Uint8Array(read!.secret)).toEqual(
            Uint8Array.from(restored.secretKey),
          );
          const login = await handleChallenge(
            {
              publicKey: id,
              secretKey: uint8ArrayToHex(restored.secretKey),
              peerId: "",
              signature: "",
              challengeId: "",
              challenge: "",
            },
            socket,
            challenge,
          );
          const digestForHost = async (host: string) =>
            new Uint8Array(
              await crypto.subtle.digest(
                "SHA-512",
                joinBytes(
                  new TextEncoder().encode(
                    `p2party-signaling-auth-v2\0${host}\0`,
                  ),
                  hexToUint8Array(challenge),
                ),
              ),
            );
          await verifyContactDigest(
            "login",
            hexToUint8Array(login.signature),
            pin,
            await digestForHost("signal.example"),
            provider,
          );
          await expect(
            verifyContactDigest(
              "login",
              hexToUint8Array(login.signature),
              pin,
              await digestForHost("other.example"),
              provider,
            ),
          ).rejects.toThrow();
          new Uint8Array(read!.secret)[0] ^= 0x80;
          await expect(
            readIdentityEd25519AtClientBoundary(async () => read),
          ).rejects.toThrow("does not match");
          expect(new Uint8Array(read!.secret).every((byte) => byte === 0)).toBe(
            true,
          );
        } finally {
          account.secretKey.fill(0);
          restored.secretKey.fill(0);
        }
      }
      setAllowedIdentitySigningSuites(["ML-DSA-65"]);
      try {
        const firstContact = await generateAccountSigningIdentity();
        try {
          expect(
            readSigningIdentityId(uint8ArrayToHex(firstContact.publicKey))
              ?.credential?.suite,
          ).toBe("ML-DSA-65");
        } finally {
          firstContact.secretKey.fill(0);
        }
        setAllowedIdentitySigningSuites([]);
        await expect(generateAccountSigningIdentity()).rejects.toThrow(
          "disabled all",
        );
      } finally {
        setAllowedIdentitySigningSuites([
          "Ed25519",
          "ML-DSA-65",
          "SLH-DSA-SHA2-192s",
        ]);
      }
      expect(loads).toBe(1);
    } finally {
      setContactSignatureProvider(provider);
    }
  },
  60_000,
);
