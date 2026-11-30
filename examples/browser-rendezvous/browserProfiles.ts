import {
  publicScanBytesPerStore,
  selectPrototypeDeliveryProfile,
  type PrototypeDeliveryProfileName,
} from "../../src/blindRendezvous/prototype/profile";

function describe(name: PrototypeDeliveryProfileName) {
  return {
    name,
    scanBytesPerStore: publicScanBytesPerStore(
      selectPrototypeDeliveryProfile(name),
    ),
  };
}

export const browserChatProfiles = {
  compact: describe("experimental-compact-v1"),
  full: describe("experimental-early-read-v1"),
} as const;
