import { describe, expect, test } from "bun:test";
import type { ServerDescriptor } from "../../src/protocol/serverDescriptor";
import type { DoorInstance } from "../../src/rooms/doorAdmission";
import type { IntroductionLookup } from "../../src/rooms/introductionLookup";
import {
  consentedLookupUrls,
  introducedLookupUrls,
} from "../../src/rooms/roomLookup";

describe("the lookup server the person agreed to, among an operator's entries", () => {
  const key = "ed25519." + "A".repeat(43);
  const stun = "stun:stun.door.example:3478";
  // As the site's default service: the operator by name and lookup URL.
  const agreed: IntroductionLookup = {
    origin: "https://stores.door.example",
    store: "https://stores.door.example",
    name: "door",
    url: stun,
  };
  const signaling: DoorInstance = {
    origin: "https://signaling.door.example",
    operator: { key, name: "door" },
    roles: { signal: { url: "wss://signaling.door.example/ws" } },
  };
  const validator: DoorInstance = {
    origin: "https://validator.door.example",
    operator: { key, name: "door" },
    roles: { lookup: { urls: ["stun:stun.door.example:5349", stun] } },
  };

  test("the operator by name: its lookup URL the person agreed to, and no other", () => {
    expect(consentedLookupUrls(agreed, [signaling, validator])).toEqual([stun]);
    expect(
      consentedLookupUrls({ ...agreed, name: "someone else" }, [
        signaling,
        validator,
      ]),
    ).toEqual([]);
  });

  test("by key, when the agreement names one", () => {
    expect(consentedLookupUrls({ ...agreed, key }, [validator])).toEqual([
      stun,
    ]);
    expect(
      consentedLookupUrls({ ...agreed, key: "ed25519." + "B".repeat(43) }, [
        validator,
      ]),
    ).toEqual([]);
  });

  test("by URL: the one agreed to, or without one a lookup at the operator's own hosts, at most one", () => {
    // Another URL of the same operator is not the one agreed to.
    expect(
      consentedLookupUrls({ ...agreed, url: "stun:stun.door.example:5349" }, [
        validator,
      ]),
    ).toEqual(["stun:stun.door.example:5349"]);
    expect(
      consentedLookupUrls({ ...agreed, url: "stun:elsewhere.example" }, [
        validator,
      ]),
    ).toEqual([]);
    // Agreed without a URL: only a lookup at the origin's or the store's
    // host, and one.
    const unnamed = {
      origin: "https://door.example",
      store: "https://stores.door.example",
      name: "door",
    };
    const own: DoorInstance = {
      ...validator,
      roles: {
        lookup: {
          urls: [
            "stun:elsewhere.example",
            "stun:stores.door.example:3478",
            "stun:door.example",
          ],
        },
      },
    };
    expect(consentedLookupUrls(unnamed, [own])).toEqual([
      "stun:stores.door.example:3478",
    ]);
  });

  test("an introduction's own entry still needs its origin and store", () => {
    const entry = {
      origin: agreed.origin,
      operator: { key, name: "door", contact: "door@example" },
      roles: {
        introduce: { url: agreed.store },
        lookup: { urls: [stun] },
      },
    } as unknown as ServerDescriptor;
    expect(introducedLookupUrls(agreed, entry)).toEqual([stun]);
    expect(
      introducedLookupUrls(agreed, {
        ...entry,
        origin: "https://other.example",
      }),
    ).toEqual([]);
    expect(
      introducedLookupUrls(agreed, {
        ...entry,
        roles: { ...entry.roles, introduce: { url: "https://other.example" } },
      } as ServerDescriptor),
    ).toEqual([]);
  });
});
