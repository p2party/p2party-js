import { describe, expect, test } from "bun:test";

import { encodeCanonical } from "../../src/blindRendezvous/canonicalSchema";
import {
  bindPairOuter,
  confirmedPairTranscriptId,
  pairAad,
  pairEdgeId,
  pairIdentitySignatureHash,
  pairIdentitySignedMessage,
  pairStepKindByte,
  sha512Prefix32,
  stableEdgeAttemptClaimSignedMessage,
  stableEdgeId,
  transportOfferCandidateId,
  transportNegotiationTranscriptId,
} from "../../src/blindRendezvous/derivations";
import {
  encodePairPlaintextV1,
  padPairPlaintextV1,
  pairIdentityUnsignedProjectionV1,
} from "../../src/blindRendezvous/pairPlaintext";
import {
  encodePairStepEnvelopeV1,
  pairPlaintextTargetBytesV1,
} from "../../src/blindRendezvous/pairStepEnvelope";
import {
  pairIdentityUnsignedProjectionV1Schema,
  pairPlaintextV1Schema,
  pairTransportCandidateV1Schema,
} from "../../src/blindRendezvous/schemas";

import type {
  PairIdentityAcceptV1,
  PairOuterPrebindingV1,
  PairPlaintextV1,
  PairStepBodyV1,
  PairStepKindV1,
  PairTransportCandidateV1,
  StableEdgeAttemptClaimV1,
  StableEdgeAttemptClaimUnsignedV1,
} from "../../src/blindRendezvous/pairPlaintext";
import type { PairStepEnvelopeV1 } from "../../src/blindRendezvous/pairStepEnvelope";

/**
 * Candidate Phase-0 pair-codec known-answer vectors.
 *
 * The expected bytes and digests below are emitted by the checked-in,
 * standalone Python standard-library reference encoder at
 * `tests/blindRendezvous/reference/pair_plaintext_vectors.py`. It knows only
 * the declared field order, primitive framing, ASCII domains, and the 32-byte SHA-512 prefix; it
 * imports no SDK schema, codec, derivation, or fixture.
 *
 * This closes the every-pair-body vector sub-gate. It does not by itself claim
 * whole-AC-035 conformance, which also requires the separately tracked outer
 * operation, store-hint, layer-boundary, and state-predecessor gates.
 */

const filled = (value: number, length = 32): Uint8Array =>
  new Uint8Array(length).fill(value);

const hex = (value: Uint8Array): string =>
  [...value].map((octet) => octet.toString(16).padStart(2, "0")).join("");

const SMALL_PAIR_PLAINTEXT_HEX =
  "0109111111111111111111111111111111111111111111111111111111111111111100022222222222222222222222222222222222222222222222222222222222222222333333333333333333333333333333333333333333333333333333333333333300000000000000000201444444444444444444444444444444444444444444444444444444444444444400015555555555555555555555555555555555555555555555555555555555555555090901000000000000000300000000";

const SMALL_PAIR_PLAINTEXT_SHA512_PREFIX32 =
  "afee1b19e2f823215246d43682f7c2244a3b7e04a3575b1fcc020fecb8c781f3";

const PADDED_SMALL_PAIR_SHA512_PREFIX32 =
  "cbbedf8c0cd3b6caa44dbda7ceb1a9a9a3103a8aa836022beb6d295392b8ce92";

const OPERATION_CARRIER_CANONICAL_HEX = "010101";
const OPERATION_CARRIER_CANDIDATE_ID =
  "d4d97f575a6af416cfa0cac54ccba224bdcc501b6134b0ae22aab5f390707fab";
const PAIR_EDGE_ID =
  "7ed209d05e088799162cd3e48e00c3009a45fb0c07df1a56641b25e51849cfbd";
const STABLE_EDGE_ID =
  "4118ba237466178efd2d6b850fcc9687aac75402704f9ead01e16499d7dc7472";
const CONFIRMED_PAIR_TRANSCRIPT_ID =
  "c4843e2ab2f892583e79df9f0f045aafe4c510a68077365b643d8f17edfa35e5";
const TRANSPORT_NEGOTIATION_TRANSCRIPT_ID =
  "f4fef57fbf62453e83aaa5cbbc8556f9bd6bd5a7ab49ed694ee69343fdce0843";
const STABLE_EDGE_CLAIM_SIGNED_MESSAGE =
  "703270617274792f737461626c652d656467652d617474656d70742d636c61696d2d7369676e61747572652f7631958ebf3c040e6db5ec43f7fa697e6ff49b2adff483e9b04411e19a8e4fab4729";

const IDENTITY_ACCEPT_PADDING_LENGTH = 2_543;
const IDENTITY_ACCEPT_PROJECTION_LENGTH = 2_855;
const IDENTITY_ACCEPT_PROJECTION_PREFIX_HEX =
  "010110101010101010101010101010101010101010101010101010101010101010100002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030";
const IDENTITY_ACCEPT_PROJECTION_SUFFIX_HEX = "00".repeat(96);
const IDENTITY_ACCEPT_PROJECTION_SHA512_PREFIX32 =
  "72120d2424e2889ede9588865fdebefbe6124043b864791e8138aa7168b7da87";
const PAIR_SEMANTIC_SLOT =
  "647181a45aa0701bd820b6ca4ac998343eb6b2bf02af02b5f046091e9c8f12a6";
const PAIR_AAD_SHA512_PREFIX32 =
  "561204036c6ac41491ad182ef6d4cf4a83c9f68be01960c2d2753a7fdceb1cc0";
const IDENTITY_TRANSCRIPT_HASH =
  "f5a33e41cdf9d7b7f1144dabcde77a6d1b53fda56ab5b549fdafdbf5f0b7bb9c";
const IDENTITY_SIGNED_MESSAGE =
  "703270617274792f706169722d6964656e746974792d7369676e61747572652f763101f5a33e41cdf9d7b7f1144dabcde77a6d1b53fda56ab5b549fdafdbf5f0b7bb9c";

interface PairBodyVector {
  readonly kind: PairStepKindV1;
  readonly bootstrap: boolean;
  readonly operationClass: 0 | 1;
  readonly unpaddedLength: number;
  readonly unpaddedSha512Prefix32: string;
  readonly unpaddedPrefixHex: string;
  readonly unpaddedSuffixHex: string;
  readonly paddingLength: number;
  readonly paddedSha512Prefix32: string;
}

/**
 * Full independent matrix for PairStepBodyV1. the 32-byte SHA-512 prefix pins every canonical
 * octet; the 94–96-byte edges make the outer framing and terminal body/padding
 * framing directly reviewable without embedding 131 KiB of repetitive hex.
 */
const PAIR_BODY_VECTORS: readonly PairBodyVector[] = [
  {
    kind: "IDENTITY_HELLO",
    bootstrap: true,
    operationClass: 0,
    unpaddedLength: 1_561,
    unpaddedSha512Prefix32:
      "454a20428b71a2059f6bf6abea603e81353d404c7931c26f8ae4c71bfed75c71",
    unpaddedPrefixHex:
      "010010101010101010101010101010101010101010101010101010101010101010100002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "747474747474747474747474747474747474747474747474747474747575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757575757500000000",
    paddingLength: 1_358,
    paddedSha512Prefix32:
      "8594334183d35de5aa51b869767377905df53bf39b506318d619d0bed3b8b560",
  },
  {
    kind: "IDENTITY_ACCEPT",
    bootstrap: true,
    operationClass: 0,
    unpaddedLength: 376,
    unpaddedSha512Prefix32:
      "70825cee7318a4de5da8d1e57960378adcfa172ffb1f0df7d412b2e61fe03265",
    unpaddedPrefixHex:
      "010111111111111111111111111111111111111111111111111111111111111111110002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "797979797979797979797979797979797979797979797979797979007a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a00000000",
    paddingLength: IDENTITY_ACCEPT_PADDING_LENGTH,
    paddedSha512Prefix32:
      "27ea03773c836b336bf5775b655573c7cfa9eb4b0afc24a5c5e118cda6bfda5a",
  },
  {
    kind: "TRANSPORT_OFFER",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 397,
    unpaddedSha512Prefix32:
      "5abf81980f8024fe9d11c8636daca0c2f9053621b703e09b9ece69425009f533",
    unpaddedPrefixHex:
      "010212121212121212121212121212121212121212121212121212121212121212120002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "838383838383830102030405060708111213141516171884848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484848484000101010100000000",
    paddingLength: 3_620,
    paddedSha512Prefix32:
      "8fc7398872c99613a0629ae9e1ba662e0b9f95222491ee398cfa6af9c461417f",
  },
  {
    kind: "TRANSPORT_ANSWER",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 447,
    unpaddedSha512Prefix32:
      "94a9d3eb1ee9cd09b4c850733c1562efaf0c2db67c884d6992dab00f163242d6",
    unpaddedPrefixHex:
      "010313131313131313131313131313131313131313131313131313131313131313130002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b00010000000010763d300d0a733d703270617274790d0a00000000",
    paddingLength: 3_570,
    paddedSha512Prefix32:
      "463670ee318f97bed56f932b8cc075427c2faff47ad6414035178ad3a2f658ce",
  },
  {
    kind: "V4_HANDSHAKE",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 2_651,
    unpaddedSha512Prefix32:
      "75f1128b5a93b134cbf08796d56e5f8ddb82c1b998e982f27df2da91b214643a",
    unpaddedPrefixHex:
      "010414141414141414141414141414141414141414141414141414141414141414140002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c00000000",
    paddingLength: 1_366,
    paddedSha512Prefix32:
      "120e01643d4270675d01299c46645fcdac890082df1035692ad3b2439fc065dd",
  },
  {
    kind: "PQ_CONTROL",
    bootstrap: false,
    operationClass: 1,
    unpaddedLength: 65_672,
    unpaddedSha512Prefix32:
      "9b9ceb021336520dc44fe6358dae020427a5190db00374387b8cc0570a04110c",
    unpaddedPrefixHex:
      "010515151515151515151515151515151515151515151515151515151515151515150002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d00000000",
    paddingLength: 3_881,
    paddedSha512Prefix32:
      "6dfaf8346765be3a1998dd3cf1f648099c17a1d9c93c0be9364853496b24da26",
  },
  {
    kind: "QUIESCE_PROPOSE",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 159,
    unpaddedSha512Prefix32:
      "be0a5701bc80b434f6e4f27f0b929edf750d2927c15855e4f5e6a17907805123",
    unpaddedPrefixHex:
      "010616161616161616161616161616161616161616161616161616161616161616160002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "202020202030303030303030303030303030303030303030303030303030303030303030300000000000000000030146464646464646464646464646464646464646464646464646464646464646460000060601212223242526272800000000",
    paddingLength: 3_858,
    paddedSha512Prefix32:
      "4624bbf16948f08f6fb7590c71c430163e3a4150d132e9793ff3eec85d7a5699",
  },
  {
    kind: "QUIESCE_ACK",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 191,
    unpaddedSha512Prefix32:
      "545473bbdd4c89170fe96e2a95f20e20978718746e6e1ea7914ea2cf38841617",
    unpaddedPrefixHex:
      "010717171717171717171717171717171717171717171717171717171717171717170002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "303030303001000000000000000301474747474747474747474747474747474747474747474747474747474747474700016767676767676767676767676767676767676767676767676767676767676767070701313233343536373800000000",
    paddingLength: 3_826,
    paddedSha512Prefix32:
      "eca9e24678a9a86afc015aa464a463b605d4ede738a5df428d5a887514c1e643",
  },
  {
    kind: "HEAL_COMPLETE",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 191,
    unpaddedSha512Prefix32:
      "11ff45f7035100efaad43f32d5f9e52ecd46a7bf79b9a7f18bdd033e7c626503",
    unpaddedPrefixHex:
      "010818181818181818181818181818181818181818181818181818181818181818180002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "303030303000000000000000000401484848484848484848484848484848484848484848484848484848484848484800016868686868686868686868686868686868686868686868686868686868686868080801414243444546474800000000",
    paddingLength: 3_826,
    paddedSha512Prefix32:
      "7f9fa5b9efbda5edc1895deb626c8ff333784a8ee2d11a30fb90db36ccfc14a8",
  },
  {
    kind: "PAIR_CHECKPOINT",
    bootstrap: false,
    operationClass: 0,
    unpaddedLength: 191,
    unpaddedSha512Prefix32:
      "da7c5759342d3b7dabecbcc8811765c7b205d7841f9c0385ce0a378a6a4a9127",
    unpaddedPrefixHex:
      "010919191919191919191919191919191919191919191919191919191919191919190002202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030",
    unpaddedSuffixHex:
      "303030303001000000000000000401494949494949494949494949494949494949494949494949494949494949494900016969696969696969696969696969696969696969696969696969696969696969090901515253545556575800000000",
    paddingLength: 3_826,
    paddedSha512Prefix32:
      "2dedf4de879094693be98f3924dbb9619c05d068991ad67800f4177733986a4f",
  },
];

interface PairEnvelopeVector {
  readonly operationClass: 0 | 1;
  readonly bootstrap: boolean;
  readonly ciphertextLength: number;
  readonly encodedLength: number;
  readonly sha512Prefix32: string;
  readonly prefixHex: string;
  readonly suffixHex: string;
}

const PAIR_ENVELOPE_VECTORS: readonly PairEnvelopeVector[] = [
  {
    operationClass: 0,
    bootstrap: true,
    ciphertextLength: 2_935,
    encodedLength: 4_096,
    sha512Prefix32:
      "f7173f3687dbbb3689542c466d96ce2384a74a0169b2192c1091599a5fa11aef",
    prefixHex:
      "01a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0010102a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
    suffixHex:
      "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
  },
  {
    operationClass: 0,
    bootstrap: false,
    ciphertextLength: 4_033,
    encodedLength: 4_096,
    sha512Prefix32:
      "3a387477083aacc77d61dfc4f6f1353db0957cb4dd774cea378dbc659997e436",
    prefixHex:
      "01b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000fc1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    suffixHex:
      "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
  },
  {
    operationClass: 1,
    bootstrap: false,
    ciphertextLength: 69_569,
    encodedLength: 69_632,
    sha512Prefix32:
      "b29854c71506c193a2573cfd186f4fbc4c5e5cbdcb9503f00d9df7f3c53520c9",
    prefixHex:
      "01b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100010fc1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    suffixHex:
      "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
  },
];

const smallPairPlaintext: PairPlaintextV1 = {
  version: 1,
  kind: "PAIR_CHECKPOINT",
  pairEdgeId: filled(0x11),
  endpointPresenceOperationIds: [filled(0x22), filled(0x33)],
  direction: 0,
  pairSequence: 2n,
  previousPairOperationId: filled(0x44),
  pairDependencies: [filled(0x55)],
  body: {
    kind: "PAIR_CHECKPOINT",
    value: { version: 1, pqEpoch: 3n },
  },
  pairPadding: new Uint8Array(0),
};

const identityAccept: PairIdentityAcceptV1 = {
  version: 1,
  responderIdentity: {
    ed25519PublicKey: filled(0x50),
    x25519PublicKey: filled(0x51),
    x25519CrossSignature: filled(0x52, 64),
  },
  responderPresenceCommitment: filled(0x53),
  responderAdmissionGrant: null,
  identityTranscriptSignature: filled(0x54, 64),
};

const identityPlaintext: PairPlaintextV1 = {
  version: 1,
  kind: "IDENTITY_ACCEPT",
  pairEdgeId: filled(0x10),
  endpointPresenceOperationIds: [filled(0x20), filled(0x30)],
  direction: 1,
  pairSequence: 0n,
  previousPairOperationId: null,
  pairDependencies: [filled(0x40)],
  body: { kind: "IDENTITY_ACCEPT", value: identityAccept },
  pairPadding: new Uint8Array(IDENTITY_ACCEPT_PADDING_LENGTH),
};

const prebinding: PairOuterPrebindingV1 = {
  version: 1,
  roomContextConfirmation: filled(0x60),
  policyHash: filled(0x61),
  logicalWindow: 0x0102030405060708n,
  expiresAfterWindow: 0x1112131415161718n,
  lifetime: "PAIR_CAUSAL",
  authorEpochEd25519Key: filled(0x62),
  authorSequence: 0n,
  previousAuthorOperationId: null,
  kind: "PAIR_STEP",
  dependencies: [],
  operationPayloadClass: 0,
  bootstrapHeaderHash: filled(0x63),
  nonce: null,
};

const unsignedClaim: StableEdgeAttemptClaimUnsignedV1 = {
  version: 1,
  stableEdgeId: filled(0xa1),
  pairEdgeId: filled(0xa2),
  confirmedPairTranscriptId: filled(0xa3),
  claimantStableEd25519PublicKey: filled(0xa4),
  claimNotBeforeLogicalWindow: 0x0102030405060708n,
  claimNotAfterLogicalWindow: 0x1112131415161718n,
};

const vectorClaim = (start: number): StableEdgeAttemptClaimV1 => ({
  version: 1,
  stableEdgeId: filled(start),
  pairEdgeId: filled(start + 1),
  confirmedPairTranscriptId: filled(start + 2),
  claimantStableEd25519PublicKey: filled(start + 3),
  claimNotBeforeLogicalWindow: 0x0102030405060708n,
  claimNotAfterLogicalWindow: 0x1112131415161718n,
  claimantSignature: filled(start + 4, 64),
});

const vectorBody = (kind: PairStepKindV1): PairStepBodyV1 => {
  switch (kind) {
    case "IDENTITY_HELLO":
      return {
        kind,
        value: {
          version: 1,
          attemptMode: "planner",
          senderIdentity: {
            ed25519PublicKey: filled(0x70),
            x25519PublicKey: filled(0x71),
            x25519CrossSignature: filled(0x72, 64),
          },
          senderPresenceCommitment: filled(0x73),
          senderAdmissionGrant: null,
          responseHybridKemPublicKey: filled(0x74, 1_216),
          identityTranscriptSignature: filled(0x75, 64),
        },
      };
    case "IDENTITY_ACCEPT":
      return {
        kind,
        value: {
          version: 1,
          responderIdentity: {
            ed25519PublicKey: filled(0x76),
            x25519PublicKey: filled(0x77),
            x25519CrossSignature: filled(0x78, 64),
          },
          responderPresenceCommitment: filled(0x79),
          responderAdmissionGrant: null,
          identityTranscriptSignature: filled(0x7a, 64),
        },
      };
    case "TRANSPORT_OFFER":
      return {
        kind,
        value: {
          version: 1,
          initiatorStableEdgeClaim: vectorClaim(0x80),
          candidates: [{ version: 1, kind: "operation-carrier" }],
        },
      };
    case "TRANSPORT_ANSWER":
      return {
        kind,
        value: {
          version: 1,
          responderStableEdgeClaim: vectorClaim(0x86),
          selectedOfferCandidateId: filled(0x8b),
          answer: {
            version: 1,
            kind: "webrtc-complete",
            exactSdpUtf8: new TextEncoder().encode("v=0\r\ns=p2party\r\n"),
          },
        },
      };
    case "V4_HANDSHAKE": {
      const frame = filled(0x8c, 2_465);
      frame[0] = 0x01;
      return { kind, value: frame };
    }
    case "PQ_CONTROL":
      return { kind, value: filled(0x8d, 65_490) };
    case "QUIESCE_PROPOSE":
      return {
        kind,
        value: { version: 1, pqEpoch: 0x2122232425262728n },
      };
    case "QUIESCE_ACK":
      return {
        kind,
        value: { version: 1, pqEpoch: 0x3132333435363738n },
      };
    case "HEAL_COMPLETE":
      return {
        kind,
        value: { version: 1, newPqEpoch: 0x4142434445464748n },
      };
    case "PAIR_CHECKPOINT":
      return {
        kind,
        value: { version: 1, pqEpoch: 0x5152535455565758n },
      };
  }
};

const vectorSlot = (
  kind: PairStepKindV1,
): readonly [
  direction: 0 | 1,
  pairSequence: bigint,
  previousPairOperationId: Uint8Array | null,
  pairDependencies: readonly Uint8Array[],
] => {
  switch (kind) {
    case "IDENTITY_HELLO":
      return [0, 0n, null, []];
    case "IDENTITY_ACCEPT":
      return [1, 0n, null, [filled(0x61)]];
    case "TRANSPORT_OFFER":
      return [0, 1n, filled(0x42), [filled(0x62)]];
    case "TRANSPORT_ANSWER":
      return [1, 1n, filled(0x43), [filled(0x63)]];
    case "V4_HANDSHAKE":
      return [0, 2n, filled(0x44), [filled(0x64)]];
    case "PQ_CONTROL":
      return [1, 2n, filled(0x45), [filled(0x65)]];
    case "QUIESCE_PROPOSE":
      return [0, 3n, filled(0x46), []];
    case "QUIESCE_ACK":
      return [1, 3n, filled(0x47), [filled(0x67)]];
    case "HEAL_COMPLETE":
      return [0, 4n, filled(0x48), [filled(0x68)]];
    case "PAIR_CHECKPOINT":
      return [1, 4n, filled(0x49), [filled(0x69)]];
  }
};

const vectorPlaintext = (
  kind: PairStepKindV1,
  kindIndex: number,
): PairPlaintextV1 => {
  const [direction, pairSequence, previousPairOperationId, pairDependencies] =
    vectorSlot(kind);
  return {
    version: 1,
    kind,
    pairEdgeId: filled(0x10 + kindIndex),
    endpointPresenceOperationIds: [filled(0x20), filled(0x30)],
    direction,
    pairSequence,
    previousPairOperationId,
    pairDependencies,
    body: vectorBody(kind),
    pairPadding: new Uint8Array(0),
  };
};

const vectorEnvelope = (vector: PairEnvelopeVector): PairStepEnvelopeV1 => ({
  version: 1,
  pairRoutingTag: filled(vector.bootstrap ? 0xa0 : 0xb0),
  bootstrapHeader: vector.bootstrap
    ? {
        version: 1,
        suiteId: 2,
        hybridKemCiphertext: filled(0xa1, 1_120),
      }
    : null,
  nonce: vector.bootstrap ? null : filled(0xb1, 24),
  pairCiphertextAndTag: filled(
    vector.bootstrap ? 0xa2 : 0xb2,
    vector.ciphertextLength,
  ),
});

describe("PairPlaintextV1 independent known-answer vectors", () => {
  test("pins all three schema-derived plaintext targets", () => {
    expect(pairPlaintextTargetBytesV1(0, true)).toBe(2_919);
    expect(pairPlaintextTargetBytesV1(0, false)).toBe(4_017);
    expect(pairPlaintextTargetBytesV1(1, false)).toBe(69_553);
  });

  test("pins every complete body before and after unique target padding", async () => {
    for (const [kindIndex, vector] of PAIR_BODY_VECTORS.entries()) {
      const plaintext = vectorPlaintext(vector.kind, kindIndex);
      const unpadded = encodeCanonical(pairPlaintextV1Schema, plaintext);
      expect(unpadded.length, `${vector.kind} unpadded length`).toBe(
        vector.unpaddedLength,
      );
      expect(
        hex(await sha512Prefix32(unpadded)),
        `${vector.kind} unpadded digest`,
      ).toBe(vector.unpaddedSha512Prefix32);
      expect(hex(unpadded.subarray(0, 96)), `${vector.kind} prefix`).toBe(
        vector.unpaddedPrefixHex,
      );
      const suffixBytes = vector.unpaddedSuffixHex.length / 2;
      expect(
        hex(unpadded.subarray(-suffixBytes)),
        `${vector.kind} suffix`,
      ).toBe(vector.unpaddedSuffixHex);

      const padded = await padPairPlaintextV1(
        plaintext,
        vector.bootstrap,
        "hybrid-mlkem768",
      );
      expect(padded.operationPayloadClass, `${vector.kind} class`).toBe(
        vector.operationClass,
      );
      expect(
        padded.plaintext.pairPadding.length,
        `${vector.kind} padding`,
      ).toBe(vector.paddingLength);
      const complete = await encodePairPlaintextV1(
        padded.plaintext,
        vector.operationClass,
        vector.bootstrap,
        "hybrid-mlkem768",
      );
      expect(complete.length, `${vector.kind} target`).toBe(
        pairPlaintextTargetBytesV1(vector.operationClass, vector.bootstrap),
      );
      expect(
        hex(await sha512Prefix32(complete)),
        `${vector.kind} padded digest`,
      ).toBe(vector.paddedSha512Prefix32);
    }
  });

  test("rejects a small established body forced into class 1", async () => {
    const vector = PAIR_BODY_VECTORS[9];
    const plaintext = vectorPlaintext(vector.kind, 9);
    const padded = await padPairPlaintextV1(
      plaintext,
      false,
      "hybrid-mlkem768",
    );

    await expect(
      encodePairPlaintextV1(padded.plaintext, 1, false, "hybrid-mlkem768"),
    ).rejects.toThrow("smallest permitted payload class");
  });

  test("rejects a padding suffix one byte longer than the unique target", async () => {
    const vector = PAIR_BODY_VECTORS[9];
    const plaintext = vectorPlaintext(vector.kind, 9);
    const padded = await padPairPlaintextV1(
      plaintext,
      false,
      "hybrid-mlkem768",
    );
    await expect(
      encodePairPlaintextV1(
        {
          ...padded.plaintext,
          pairPadding: new Uint8Array(vector.paddingLength + 1),
        },
        0,
        false,
        "hybrid-mlkem768",
      ),
    ).rejects.toThrow("pairPadding must be exactly");
  });

  test("pins one complete small plaintext and its target-padded encoding", async () => {
    const unpadded = encodeCanonical(pairPlaintextV1Schema, smallPairPlaintext);
    expect(hex(unpadded)).toBe(SMALL_PAIR_PLAINTEXT_HEX);
    expect(hex(await sha512Prefix32(unpadded))).toBe(
      SMALL_PAIR_PLAINTEXT_SHA512_PREFIX32,
    );

    const padded = await padPairPlaintextV1(
      smallPairPlaintext,
      false,
      "hybrid-mlkem768",
    );
    expect(padded.operationPayloadClass).toBe(0);
    expect(padded.plaintext.pairPadding.length).toBe(3_826);
    const complete = await encodePairPlaintextV1(
      padded.plaintext,
      padded.operationPayloadClass,
      false,
      "hybrid-mlkem768",
    );
    expect(complete.length).toBe(4_017);
    expect(hex(await sha512Prefix32(complete))).toBe(
      PADDED_SMALL_PAIR_SHA512_PREFIX32,
    );
  });

  test("pins candidate framing, CandidateId, and symmetric PairEdgeId", async () => {
    const carrier: PairTransportCandidateV1 = {
      version: 1,
      kind: "operation-carrier",
    };
    expect(hex(encodeCanonical(pairTransportCandidateV1Schema, carrier))).toBe(
      OPERATION_CARRIER_CANONICAL_HEX,
    );
    expect(hex(await transportOfferCandidateId(carrier))).toBe(
      OPERATION_CARRIER_CANDIDATE_ID,
    );

    const roomContextId = filled(0x01);
    const firstPresence = filled(0x02);
    const secondPresence = filled(0x03);
    expect(
      hex(await pairEdgeId(roomContextId, firstPresence, secondPresence)),
    ).toBe(PAIR_EDGE_ID);
    expect(
      hex(await pairEdgeId(roomContextId, secondPresence, firstPresence)),
    ).toBe(PAIR_EDGE_ID);
  });

  test("pins selected pair identity and transport transcript derivations", async () => {
    const pairKinds: readonly PairStepKindV1[] = [
      "IDENTITY_HELLO",
      "IDENTITY_ACCEPT",
      "TRANSPORT_OFFER",
      "TRANSPORT_ANSWER",
      "V4_HANDSHAKE",
      "PQ_CONTROL",
      "QUIESCE_PROPOSE",
      "QUIESCE_ACK",
      "HEAL_COMPLETE",
      "PAIR_CHECKPOINT",
    ];
    expect(pairKinds.map((kind) => hex(pairStepKindByte(kind)))).toEqual([
      "00",
      "01",
      "02",
      "03",
      "04",
      "05",
      "06",
      "07",
      "08",
      "09",
    ]);
    expect(
      hex(await stableEdgeId(filled(0x01), filled(0x04), filled(0x05))),
    ).toBe(STABLE_EDGE_ID);
    expect(
      hex(await confirmedPairTranscriptId(filled(0x06), filled(0x07))),
    ).toBe(CONFIRMED_PAIR_TRANSCRIPT_ID);
    expect(
      hex(await transportNegotiationTranscriptId(filled(0x08), filled(0x09))),
    ).toBe(TRANSPORT_NEGOTIATION_TRANSCRIPT_ID);
    expect(hex(await stableEdgeAttemptClaimSignedMessage(unsignedClaim))).toBe(
      STABLE_EDGE_CLAIM_SIGNED_MESSAGE,
    );
  });

  test("pins identity projection bytes, transcript hash, and signed message", async () => {
    const projection = pairIdentityUnsignedProjectionV1(identityPlaintext);
    const projectionBytes = encodeCanonical(
      pairIdentityUnsignedProjectionV1Schema,
      projection,
    );
    expect(projectionBytes.length).toBe(IDENTITY_ACCEPT_PROJECTION_LENGTH);
    expect(hex(projectionBytes.subarray(0, 96))).toBe(
      IDENTITY_ACCEPT_PROJECTION_PREFIX_HEX,
    );
    expect(hex(projectionBytes.subarray(-96))).toBe(
      IDENTITY_ACCEPT_PROJECTION_SUFFIX_HEX,
    );
    expect(hex(await sha512Prefix32(projectionBytes))).toBe(
      IDENTITY_ACCEPT_PROJECTION_SHA512_PREFIX32,
    );

    const binding = await bindPairOuter(prebinding, filled(0x64));
    expect(hex(binding.semanticSlot)).toBe(PAIR_SEMANTIC_SLOT);
    const aad = await pairAad(binding);
    expect(aad.length).toBe(243);
    expect(hex(await sha512Prefix32(aad))).toBe(PAIR_AAD_SHA512_PREFIX32);
    expect(hex(await pairIdentitySignatureHash(binding, projection))).toBe(
      IDENTITY_TRANSCRIPT_HASH,
    );
    expect(hex(await pairIdentitySignedMessage(binding, projection))).toBe(
      IDENTITY_SIGNED_MESSAGE,
    );

    await expect(
      pairIdentitySignatureHash(binding, {
        ...projection,
        kind: "IDENTITY_HELLO",
      }),
    ).rejects.toThrow("kind and body discriminator disagree");
  });

  test("rejects protocol-impossible outer transcript values", async () => {
    const routingTag = filled(0x64);
    for (const invalid of [
      { ...prebinding, lifetime: "WINDOW_TRANSIENT" },
      { ...prebinding, kind: "PRESENCE" },
      { ...prebinding, dependencies: [filled(0x70)] },
      { ...prebinding, operationPayloadClass: 255 },
      {
        ...prebinding,
        operationPayloadClass: 1,
        nonce: null,
      },
      {
        ...prebinding,
        bootstrapHeaderHash: filled(0x63),
        nonce: filled(0x71, 24),
      },
    ])
      await expect(bindPairOuter(invalid, routingTag)).rejects.toThrow();

    const binding = await bindPairOuter(prebinding, routingTag);
    await expect(
      pairAad({ ...binding, semanticSlot: filled(0xff) }),
    ).rejects.toThrow("semantic slot does not match");
  });
});

describe("PairStepEnvelopeV1 independent known-answer vectors", () => {
  test("pins every legal suite-1 header/class form", async () => {
    for (const vector of PAIR_ENVELOPE_VECTORS) {
      const encoded = encodePairStepEnvelopeV1(
        vectorEnvelope(vector),
        vector.operationClass,
      );
      const label = `class ${String(vector.operationClass)} ${
        vector.bootstrap ? "bootstrap" : "established"
      }`;
      expect(encoded.length, `${label} length`).toBe(vector.encodedLength);
      expect(hex(await sha512Prefix32(encoded)), `${label} digest`).toBe(
        vector.sha512Prefix32,
      );
      expect(hex(encoded.subarray(0, 96)), `${label} prefix`).toBe(
        vector.prefixHex,
      );
      const suffixBytes = vector.suffixHex.length / 2;
      expect(hex(encoded.subarray(-suffixBytes)), `${label} suffix`).toBe(
        vector.suffixHex,
      );
    }
  });
});
