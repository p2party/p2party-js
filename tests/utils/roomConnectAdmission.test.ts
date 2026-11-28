import { describe, expect, test } from "bun:test";

import { DEFAULT_ROOM_POLICY_V1 } from "../../src/roomPolicy";
import { resolveRoomConnectAdmission } from "../../src/utils/roomConnectAdmission";
import { MIN_ROOM_PIN_LENGTH } from "../../src/utils/constants";

const pinPolicy = {
  ...DEFAULT_ROOM_POLICY_V1,
  revision: 1,
  authMode: "pin" as const,
};

describe("room connection admission", () => {
  test("a persisted PIN policy cannot become no-PIN when Redux is empty", () => {
    expect(() =>
      resolveRoomConnectAdmission({
        persistedPolicy: pinPolicy,
        hasTransientPin: false,
      }),
    ).toThrow("requires a PIN");

    expect(
      resolveRoomConnectAdmission({
        persistedPolicy: pinPolicy,
        providedPin: new TextEncoder().encode("482913"),
        hasTransientPin: false,
      }),
    ).toEqual(pinPolicy);
  });

  test("an inactive in-memory PIN policy still requires its erased PIN", () => {
    expect(() =>
      resolveRoomConnectAdmission({
        existingPolicy: pinPolicy,
        hasTransientPin: false,
      }),
    ).toThrow("requires a PIN");
  });

  test("persisted policy immutability is checked before activation", () => {
    expect(() =>
      resolveRoomConnectAdmission({
        persistedPolicy: pinPolicy,
        requestedPolicy: DEFAULT_ROOM_POLICY_V1,
        providedPin: new Uint8Array([1]),
        hasTransientPin: false,
      }),
    ).toThrow("immutable");
  });

  describe("SEC-SDK-7: a PIN shorter than MIN_ROOM_PIN_LENGTH is refused", () => {
    const admit = (pin: Uint8Array) =>
      resolveRoomConnectAdmission({
        requestedPolicy: pinPolicy,
        providedPin: pin,
        hasTransientPin: false,
      });
    const text = (value: string) => new TextEncoder().encode(value);

    test("the minimum is six", () => {
      expect(MIN_ROOM_PIN_LENGTH).toBe(6);
    });

    test("a 1-digit and a 5-digit PIN are refused with an error naming the minimum", () => {
      for (const pin of ["7", "48291"])
        expect(() => admit(text(pin))).toThrow(
          `at least ${String(MIN_ROOM_PIN_LENGTH)} characters`,
        );
    });

    test("six digits and a passphrase are accepted", () => {
      expect(admit(text("482913"))).toEqual(pinPolicy);
      expect(admit(text("correct horse battery staple"))).toEqual(pinPolicy);
    });

    test("length counts code points, not bytes", () => {
      // Five two-byte characters are ten bytes and still five characters.
      expect(() => admit(text("ééééé"))).toThrow("at least 6 characters");
      expect(admit(text("éééééé"))).toEqual(pinPolicy);
      expect(() => admit(text("🔑🔑🔑🔑🔑"))).toThrow("at least 6 characters");
    });

    test("a byte that is not UTF-8 counts as one character", () => {
      expect(admit(new Uint8Array(6).fill(0xbb))).toEqual(pinPolicy);
      expect(() => admit(new Uint8Array(5).fill(0xbb))).toThrow(
        "at least 6 characters",
      );
    });
  });
});
