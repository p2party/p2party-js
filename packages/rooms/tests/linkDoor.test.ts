/**
 * The door of an invitation link: its keys come from the link's secret
 * through HKDF-SHA-512, and it is held at the operator that runs the
 * link's introductions.
 */
import "./support/environment";
import { describe, expect, test } from "bun:test";
import { hkdfSync, createHash, createPublicKey, verify } from "node:crypto";
import {
  deriveLinkDoor,
  LINK_DOOR_DOMAIN,
  linkDoorInstances,
  linkDoorOrigin,
  sameDoorRecord,
} from "../src/linkDoor";
import { signDoor, verifyDoor } from "../src/doorSignaling";
import { DOOR_RECORD_SUITE } from "../src/rollingGroupRecords";
import { hostedStores } from "../src/hostedBlindChat";
import { BASE64URL } from "@p2party/protocol";

const issuer = "12".repeat(32);
/** The link secret 00 01 … 1f, as a link carries it. */
const secretBytes = Uint8Array.from({ length: 32 }, (_, i) => i);
const secret = secretBytes.toBase64(BASE64URL);

describe("a link's door is derived from the link's secret", () => {
  test("known answer: HKDF-SHA-512, salt p2party/link-door/v1", async () => {
    expect(LINK_DOOR_DOMAIN).toBe("p2party/link-door/v1");
    expect(secret).toBe("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
    const door = await deriveLinkDoor(secret, issuer);
    // Computed once with Node's own HKDF, SHA-512 and Ed25519
    // (hkdfSync, createHash, createPrivateKey), not with this code.
    expect(door.keys.pin.toHex()).toBe(
      "1e2441b10e3482555b445f80394b3e1594da134b7539b0f8acc5893681e65d5c",
    );
    expect(door.keys.locator).toBe(
      "2b9b5c925aa798221ca657dda1c459554cc5c8e71b1d0980afa40ad2281625c7cdb68f3463e3f05185d926d11d85c14e0134b83a9fc657d7afbc81335304ac16",
    );
    expect(door.keys.locatorCommitment).toBe(
      "a904721763c501287c255ec43cd56e6f4d1457718e22be2848f285b7cb57655f8bd92f47f106e0303216b7fe92341aa60acdb15d395adddb3dc18086f402893f",
    );
    expect(door.doorKey.publicKey.toHex()).toBe(
      "629142b75cf4dd46812bbeea7c186e7542d056bc2dfeb1ef04f8a5575c85b6b7",
    );
  });

  test("the vector agrees with an independent HKDF, SHA-512 and Ed25519", async () => {
    const door = await deriveLinkDoor(secret, issuer);
    const hkdf = (info: string) =>
      new Uint8Array(
        hkdfSync("sha512", secretBytes, LINK_DOOR_DOMAIN, info, 32),
      );
    expect(door.keys.pin).toEqual(hkdf("pin"));
    const locator = createHash("sha512")
      .update("p2party/one-room/locator/v1\0" + hkdf("capability").toHex())
      .digest();
    expect(door.keys.locator).toBe(locator.toString("hex"));
    expect(door.keys.locatorCommitment).toBe(
      createHash("sha512")
        .update("p2party/one-room/locator-commitment/v1\0")
        .update(locator)
        .digest("hex"),
    );
    // The door key is the Ed25519 key of the seed HKDF gives for `door-key`.
    const message = new TextEncoder().encode("p2party link door");
    const signature = await signDoor(door.doorKey, message);
    const publicKey = createPublicKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        x: door.doorKey.publicKey.toBase64(BASE64URL),
      },
      format: "jwk",
    });
    expect(verify(null, message, publicKey, signature)).toBe(true);
    const seeded = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "OKP",
        crv: "Ed25519",
        x: door.doorKey.publicKey.toBase64(BASE64URL),
        d: hkdf("door-key").toBase64(BASE64URL),
      },
      "Ed25519",
      false,
      ["sign"],
    );
    // Ed25519 signatures are deterministic: the same seed, the same bytes.
    expect(
      new Uint8Array(await crypto.subtle.sign("Ed25519", seeded, message)),
    ).toEqual(signature);
  });

  test("both ends derive the same door; another secret, another door", async () => {
    const [host, guest, other] = await Promise.all([
      deriveLinkDoor(secret, issuer),
      deriveLinkDoor(secret, issuer),
      deriveLinkDoor(
        Uint8Array.from(secretBytes).fill(1, 0, 1).toBase64(BASE64URL),
        issuer,
      ),
    ]);
    expect(guest.keys).toEqual(host.keys);
    expect(sameDoorRecord(guest.record, host.record)).toBe(true);
    expect(host.record).toEqual({
      state: "on",
      epoch: 1,
      suite: DOOR_RECORD_SUITE,
      locatorCommitment: host.keys.locatorCommitment,
      doorKey: host.doorKey.publicKey.toBase64(BASE64URL),
      by: issuer,
    });
    // What one end signs with the door key, the other verifies.
    const message = crypto.getRandomValues(new Uint8Array(40));
    expect(
      await verifyDoor(
        guest.record.doorKey!,
        message,
        await signDoor(host.doorKey, message),
      ),
    ).toBe(true);
    for (const field of ["locator", "locatorCommitment"] as const)
      expect(other.keys[field]).not.toBe(host.keys[field]);
    expect(other.keys.pin).not.toEqual(host.keys.pin);
    expect(other.record.doorKey).not.toBe(host.record.doorKey);
    expect(sameDoorRecord(other.record, host.record)).toBe(false);
    // The three values of one link are unrelated to one another.
    expect(host.keys.pin.toHex()).not.toBe(host.doorKey.publicKey.toHex());
    // A secret that is not 32 bytes of base64url is no link secret.
    await expect(deriveLinkDoor("short", issuer)).rejects.toThrow();
    await expect(deriveLinkDoor(secret + "A", issuer)).rejects.toThrow();
  });
});

describe("a link's door is held at the operator of its introductions", () => {
  const entry = (origin: string, key: string, signal = true) => ({
    origin,
    operator: { key },
    roles: signal ? { signal: { url: "wss://x/ws" } } : {},
  });
  const [store] = hostedStores();
  const directory = [
    entry(store, "ed25519.ours"),
    entry("https://signal-2.ours.test", "ed25519.ours"),
    entry("https://stores-only.ours.test", "ed25519.ours", false),
    entry("https://other.test", "ed25519.other"),
  ];
  test("hosted stores: every signal instance of the stores' operator, and no other", () => {
    expect(linkDoorInstances({}, directory).map((i) => i.origin)).toEqual([
      store,
      "https://signal-2.ours.test",
    ]);
    expect(
      linkDoorInstances({ service: { kind: "reserved" } }, directory).length,
    ).toBe(2);
  });
  test("named operators: the first operator's key", () => {
    expect(
      linkDoorInstances(
        {
          service: {
            kind: "operators",
            operators: [
              { key: "ed25519.other", origin: "https://other.test" },
              { key: "ed25519.ours", origin: "https://ours.test" },
            ],
          },
        },
        directory,
      ).map((i) => i.origin),
    ).toEqual(["https://other.test"]);
  });
  test("custom stores: the operator of the first store", () => {
    expect(
      linkDoorInstances(
        {
          service: {
            kind: "custom",
            origins: ["https://other.test", "https://b.test"],
          },
        },
        directory,
      ).map((i) => i.origin),
    ).toEqual(["https://other.test"]);
  });
  test("the origin every member keeps out of its lookup, from the invitation alone (R1)", () => {
    expect(
      linkDoorOrigin({
        service: {
          kind: "operators",
          operators: [{ key: "ed25519.x", origin: "https://x.test" }],
        },
      }),
    ).toBe("https://x.test");
    expect(
      linkDoorOrigin({
        service: { kind: "custom", origins: ["https://b.test"] },
      }),
    ).toBe("https://b.test");
    expect(linkDoorOrigin({})).toBe(hostedStores()[0]);
  });
  test("an operator the directory does not list has no door", () => {
    expect(linkDoorInstances({}, [directory[3]])).toEqual([]);
    expect(
      linkDoorInstances(
        {
          service: {
            kind: "operators",
            operators: [{ key: "ed25519.x", origin: "https://x.test" }],
          },
        },
        directory,
      ),
    ).toEqual([]);
  });
});
