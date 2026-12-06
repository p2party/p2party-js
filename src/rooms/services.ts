import type {
  ContactSignatureProvider,
  IdentitySigningSuite,
} from "../session/session";
import {
  roomSetting,
  roomEnvironment,
  type BlindRendezvous,
  type RoomCryptoPolicy,
} from "./environment";

const SDK_ROOM_CRYPTO: RoomCryptoPolicy = {
  identity: ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-192s"],
  keyAgreement: ["X25519"],
  pinAuthentication: ["CPace"],
  hybridSuites: ["hybrid-mlkem512", "hybrid-mlkem768", "hybrid-mlkem1024"],
};

export const roomWasmBinary = (): Promise<ArrayBuffer> =>
  roomSetting("loadWasmBinary")();

export const roomContactProvider = (): Promise<ContactSignatureProvider> =>
  roomSetting("contactSignatureProvider")();

export const roomCryptoPolicy = (): RoomCryptoPolicy =>
  roomEnvironment().cryptoPolicy ?? SDK_ROOM_CRYPTO;

export const roomSigningPreference = ():
  (() => Promise<IdentitySigningSuite>) | undefined =>
  roomEnvironment().signingPreference;

export const roomBlindRendezvous = (): BlindRendezvous =>
  roomSetting("blindRendezvous");
