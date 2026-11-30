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

export const compactChatWindows = [1000, 500, 200, 145] as const;

export const browserChatProfiles = {
  compact: {
    ...describe("experimental-compact-v1"),
    windows: compactChatWindows,
  },
  full: describe("experimental-early-read-v1"),
} as const;
