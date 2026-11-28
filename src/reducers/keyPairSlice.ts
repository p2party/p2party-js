import { createSlice } from "@reduxjs/toolkit";
import { isHexadecimal, isUUID } from "../utils/formatValidation";
import { DISCARDED_IDENTITY_STORAGE_KEYS } from "../utils/constants";

import type { PayloadAction } from "@reduxjs/toolkit";

export interface KeyPair {
  peerId: string;
  challengeId: string;
  publicKey: string;
  secretKey: string;
  challenge: string;
  signature: string;
}

export interface SetKeyPair {
  publicKey: string;
  secretKey: string;
}

export interface SetPeerData {
  peerId: string;
  challenge: string;
  signature: string;
}

export interface SetChallengeId {
  challengeId: string;
}

export interface SetReconnectData extends SetPeerData {
  challengeId: string;
}

for (const key of DISCARDED_IDENTITY_STORAGE_KEYS) localStorage.removeItem(key);

const initialState: KeyPair = {
  peerId: localStorage.getItem("peerId") ?? "",
  publicKey: localStorage.getItem("publicKey") ?? "",
  // Secrets are restored from the WebCrypto-wrapped IndexedDB identity record
  // when a connection starts; never hydrate them from plaintext localStorage.
  secretKey: "",
  // A socket's login proof is its own: each new socket authenticates afresh,
  // so none is kept across a reload.
  challengeId: "",
  challenge: "",
  signature: "",
};

const keyPairSlice = createSlice({
  name: "keyPair",
  initialState,
  reducers: {
    setKeyPair: (state, action: PayloadAction<SetKeyPair>) => {
      const { publicKey, secretKey } = action.payload;

      if (publicKey.length === 64 && secretKey.length === 128) {
        state.publicKey = action.payload.publicKey;
        state.secretKey = action.payload.secretKey;
      }
    },

    setReconnectData: (state, action: PayloadAction<SetReconnectData>) => {
      const { peerId, challenge, signature, challengeId } = action.payload;

      if (
        isUUID(peerId, 4) &&
        isUUID(challengeId) &&
        isHexadecimal(challenge) &&
        isHexadecimal(signature) &&
        challenge.length === 64 &&
        // signature.length === 1024
        signature.length === 128
      ) {
        state.peerId = peerId;
        state.challenge = challenge;
        state.signature = signature;
        state.challengeId = challengeId;
      }
    },

    setPeerData: (state, action: PayloadAction<SetPeerData>) => {
      const { peerId, challenge, signature } = action.payload;

      if (
        isUUID(peerId, 4) &&
        isHexadecimal(challenge) &&
        isHexadecimal(signature) &&
        challenge.length === 64 &&
        // signature.length === 1024
        signature.length === 128
      ) {
        state.peerId = peerId;
        state.challenge = challenge;
        state.signature = signature;
      }
    },

    setChallengeId: (state, action: PayloadAction<SetChallengeId>) => {
      const { challengeId } = action.payload;

      if (isUUID(challengeId)) state.challengeId = challengeId;
    },

    resetIdentity: () => {
      return {
        peerId: "",
        challengeId: "",
        publicKey: "",
        secretKey: "",
        challenge: "",
        signature: "",
      };
    },
  },
});

export const {
  setKeyPair,
  setReconnectData,
  setPeerData,
  setChallengeId,
  resetIdentity,
} = keyPairSlice.actions;
export const keyPairSelector = (state: {
  readonly keyPair: KeyPair;
}): KeyPair => state.keyPair;
export default keyPairSlice.reducer;
