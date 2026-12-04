import { describe, expect, test } from "bun:test";

import {
  deriveHpkeRecipientKeyPair,
  HPKE_CHACHA20POLY1305_AEAD_ID,
  HPKE_HASH_BYTES,
  HPKE_HKDF_SHA512_KDF_ID,
  HPKE_KEY_BYTES,
  HPKE_MAX_EXPORT_BYTES,
  HPKE_MLKEM768_X25519_KEM_ID,
  HPKE_MLKEM768_X25519_SUITE,
  HPKE_MODE_PSK,
  HPKE_NONCE_BYTES,
  HPKE_PAIR_PSK_BYTES,
  HPKE_PAIR_PSK_ID_BYTES,
  HPKE_TAG_BYTES,
  setupHpkeBaseSenderForConformance,
  setupHpkePskRecipient,
  setupHpkePskSenderDeterministically,
} from "../../src/cryptography/hpke";
import { loadTestModule } from "../../src/cryptography/testModule";

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex, "hex"));

const sha512Hex = async (bytes: Uint8Array): Promise<string> =>
  Buffer.from(
    await globalThis.crypto.subtle.digest("SHA-512", bytes.slice().buffer),
  ).toString("hex");

const expectBytesEqual = (actual: Uint8Array, expected: Uint8Array): void => {
  expect(Buffer.from(actual)).toEqual(Buffer.from(expected));
};

const proxiedBytes = (length: number): Uint8Array =>
  new Proxy(new Uint8Array(length), {
    get(target, property) {
      return Reflect.get(target, property, target) as unknown;
    },
  });

// KEM inputs and outputs come from hpkewg/hpke-pq test-vectors.json at
// 6433c8fce0b8b749dfc86c1095081a88698ccfab. Ciphertexts and exports
// independently apply RFC 9180 KDF 0x0003 using Node HMAC and ChaCha20-Poly1305.
const SUITE_VECTOR = {
  ikmR: "c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0",
  recipientSecretKey:
    "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be",
  recipientPublicKeySha512:
    "7ea817b9018369bcaf83d28e275a5220365b9f606fa6eb9bb95399c0aadc06665359b67e64be53f1f95b018a0499fa3f315f5b3aa7982458261e0e3da98d2e02",
  recipientX25519PublicKey:
    "641763ebe08e7add5686b0ed1d1e7053982aa616130939d0a09462df7dc74d05",
  ikmE: "c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fad4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3",
  encapsulatedKeySha512:
    "bf7a99e9ce88dc3688a355042c69bf0f7677f103b1ec786c2c6cd95d7f103db8e006a7fad316268ad71c5a7b7e78818cd5338437518ec39b2d17a6458dfde1c7",
  encapsulatedX25519PublicKey:
    "17c35fe4c5c802e43349d7bc95c8b40c001449d3251c1d92ff6d5c3b08c4b27c",
  info: "34663634363532303666366532303631323034373732363536333639363136653230353537323665",
  plaintext:
    "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739",
  firstAad: "436f756e742d30",
  firstCiphertext:
    "2655fbddc3c4af91a80c1d29c02b045b58b527e40fa27f94d05dc78b1bf51ccd10f1a82e05eded4e96dd6940c858e69a53cba3b0ae2de63bffb92ea8ccd3f4f60671cc313137faf5914a",
  secondAad: "436f756e742d31",
  secondCiphertext:
    "efcebe2ef199006979daaad87137e88841f7e9d8437192d265dba2f9a64fc2105a53a06eb45880d40557d48c0c2e6a4794b68101245ae40bc9d03328d09168a85cff2d068f26d42215f6",
  additionalEncryptions: [
    {
      aad: "436f756e742d32",
      ciphertext:
        "b7ee3998e104de606feed18ad57ceb8db7913b140f3b7f4c7576356b9d1ee1b61dacfd3fe3fb18a774a66cb53f47aea00f976c8692f0108aa0cc935d7a7f45b5bc76c23f87c7009b11e4",
    },
    {
      aad: "436f756e742d33",
      ciphertext:
        "29ce7231f69f306a2410878c03ea46132cf3d20a49c46d631c22eec4cc27ec406dc0e55b44afccb385a7e9659415ec89164a2e2cefe7abe18f7fd1ed1c0c6be4934ca605f18801064ada",
    },
    {
      aad: "436f756e742d34",
      ciphertext:
        "d4fa0cbc33049be09b3cb75619fc33a1b9fe807e7cb577ca3da55e1da92c64b3c4a1142b417069a1e100fdb180a54ee15ccd3be3a58e956bf5c1eb7cc62869163cd04b835e210d1b4e03",
    },
    {
      aad: "436f756e742d35",
      ciphertext:
        "a34dd48c061712432c2577c78749be02b2ad32b70873ee49b9767b0fcdc7dca551c054573920139432c6cd4791fada52c03b40db00e7f9eae8ca786af0806449470a17bf64afe01c1ccc",
    },
    {
      aad: "436f756e742d36",
      ciphertext:
        "0360815ce4d915a32004daba125bb0fbcd85fea5742f711679905fab14d5703fcebf0ac51d86eaa92e72536b081bcf0e4609e7a2d38d0c686884a84526b98273e3664460c25dc3cc7daa",
    },
    {
      aad: "436f756e742d37",
      ciphertext:
        "395b6b58dbf068c4a065558f0dedce8db6194ddc0c01eefc0e83ca6d82f892d584b8355d955be5f5d72b74cfea047a9d0546c6e1cba43d7a40d64b6ca6a7d563634ccbaa18f91e0fb05b",
    },
    {
      aad: "436f756e742d38",
      ciphertext:
        "a42e07bf502251b4dc7f1012541c33ee9aceb2258ae7c4d803e092e41997aea273da6d5888f37cb4c29a12c4ebac30f8f62cacb3441c162edefab63247bd830133452c6df05ecc9b4ad2",
    },
    {
      aad: "436f756e742d39",
      ciphertext:
        "7ecb082962dd27df459541f3a86b653f94043be779236a23e1e2860999c6a68fa6a3a3793d4c8e06c8d2a02b9f0103278a93fecf6f8e488e7b61272be455a135455e91e651b7ff557e19",
    },
  ],
  exporterContext: "70736575646f72616e646f6d30",
  exportedValue:
    "2d3a255b59d867584aa6b3025161fa142a69f679bd29691b86aed94b9f0fb43f",
  additionalExports: [
    {
      context: "70736575646f72616e646f6d31",
      value: "9df5b94ea4b8f469d198c246309a00cd9b87b36a48b6bfead75328a7a5ab92d6",
    },
    {
      context: "70736575646f72616e646f6d32",
      value: "7b4abe22e0191fe72dc2a003fda7525206a07e6cfc317ebdd74f689fc61a8f40",
    },
    {
      context: "70736575646f72616e646f6d33",
      value: "b1cf45413c1b8b7a336148f28bcf81670c5bd4657bc948d31168227d19622324",
    },
    {
      context: "70736575646f72616e646f6d34",
      value: "718d6cf6eab8aefb29b382b47edbc8f162961d95bdf1bb374c78117664fb67fa",
    },
  ],
};
const LOCAL_PSK_VECTOR = {
  psk: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  pskId: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
  ciphertext:
    "2e386139e63562f619f18506b09d2dbb2cf03b4a4711375d74947428abccefa3bd5ecb15c73266e2751ee42cad8b21b249d57836762211d1075aa73c869343ebf4bd907a67647ac3e5ed",
  exportedValue:
    "714267e354dc249f55f36db8f0d59e9a11f028a2f23002a2adbbb705c8562bbe",
};

const module = await loadTestModule();

describe("fixed MLKEM768-X25519 HPKE suite", () => {
  test("freezes the complete suite geometry and identifiers", () => {
    expect(HPKE_MLKEM768_X25519_KEM_ID).toBe(0x647a);
    expect(HPKE_HKDF_SHA512_KDF_ID).toBe(0x0003);
    expect(HPKE_CHACHA20POLY1305_AEAD_ID).toBe(0x0003);
    expect(HPKE_MODE_PSK).toBe(0x01);
    expect(HPKE_HASH_BYTES).toBe(64);
    expect(HPKE_KEY_BYTES).toBe(32);
    expect(HPKE_NONCE_BYTES).toBe(12);
    expect(HPKE_TAG_BYTES).toBe(16);
    expect(HPKE_PAIR_PSK_BYTES).toBe(32);
    expect(HPKE_PAIR_PSK_ID_BYTES).toBe(32);
    expect(HPKE_MAX_EXPORT_BYTES).toBe(16_320);
    expect(HPKE_MLKEM768_X25519_SUITE).toEqual({
      specification: {
        kem: "draft-ietf-hpke-pq-05",
        kemKeyDerivation: "draft-ietf-hpke-hpke-03",
        keySchedule: "RFC 9180",
      },
      kemId: 0x647a,
      kdfId: 0x0003,
      aeadId: 0x0003,
      publicKeyBytes: 1_216,
      secretKeyBytes: 32,
      encapsulatedKeyBytes: 1_120,
      sharedSecretBytes: 32,
      keyBytes: 32,
      nonceBytes: 12,
      tagBytes: 16,
      pskBytes: 32,
      pskIdBytes: 32,
    });
  });

  test("matches the published KEM transcript and independent SHA-512 base-mode schedule", async () => {
    const ikmR = fromHex(SUITE_VECTOR.ikmR);
    const ikmE = fromHex(SUITE_VECTOR.ikmE);
    const info = fromHex(SUITE_VECTOR.info);
    const originalIkmR = Uint8Array.from(ikmR);
    const originalIkmE = Uint8Array.from(ikmE);
    const originalInfo = Uint8Array.from(info);

    const keyPair = await deriveHpkeRecipientKeyPair(ikmR, module);
    expect(keyPair.secretKey).toEqual(fromHex(SUITE_VECTOR.recipientSecretKey));
    expect(await sha512Hex(keyPair.publicKey)).toBe(
      SUITE_VECTOR.recipientPublicKeySha512,
    );
    expectBytesEqual(
      keyPair.publicKey.slice(-32),
      fromHex(SUITE_VECTOR.recipientX25519PublicKey),
    );

    const setup = await setupHpkeBaseSenderForConformance({
      module,
      recipientPublicKey: keyPair.publicKey,
      info,
      encapsulationRandomness: ikmE,
    });
    expect(await sha512Hex(setup.encapsulatedKey)).toBe(
      SUITE_VECTOR.encapsulatedKeySha512,
    );
    expectBytesEqual(
      setup.encapsulatedKey.slice(-32),
      fromHex(SUITE_VECTOR.encapsulatedX25519PublicKey),
    );
    expect(
      setup.context.seal(
        fromHex(SUITE_VECTOR.firstAad),
        fromHex(SUITE_VECTOR.plaintext),
      ),
    ).toEqual(fromHex(SUITE_VECTOR.firstCiphertext));
    expect(
      setup.context.seal(
        fromHex(SUITE_VECTOR.secondAad),
        fromHex(SUITE_VECTOR.plaintext),
      ),
    ).toEqual(fromHex(SUITE_VECTOR.secondCiphertext));
    for (const encryption of SUITE_VECTOR.additionalEncryptions)
      expect(
        setup.context.seal(
          fromHex(encryption.aad),
          fromHex(SUITE_VECTOR.plaintext),
        ),
      ).toEqual(fromHex(encryption.ciphertext));
    expect(setup.context.sequence).toBe(10n);
    expect(
      await setup.context.exportSecret(
        fromHex(SUITE_VECTOR.exporterContext),
        32,
      ),
    ).toEqual(fromHex(SUITE_VECTOR.exportedValue));
    for (const exported of SUITE_VECTOR.additionalExports)
      expect(
        await setup.context.exportSecret(fromHex(exported.context), 32),
      ).toEqual(fromHex(exported.value));

    // Every API borrows rather than consumes caller-owned input.
    expect(ikmR).toEqual(originalIkmR);
    expect(ikmE).toEqual(originalIkmE);
    expect(info).toEqual(originalInfo);

    setup.context.destroy();
    keyPair.destroy();
  });

  test("matches the independently derived PSK fixture and round-trips", async () => {
    const keyPair = await deriveHpkeRecipientKeyPair(
      fromHex(SUITE_VECTOR.ikmR),
      module,
    );
    const recipientPublicKey = Uint8Array.from(keyPair.publicKey);
    const info = fromHex(SUITE_VECTOR.info);
    const psk = fromHex(LOCAL_PSK_VECTOR.psk);
    const pskId = fromHex(LOCAL_PSK_VECTOR.pskId);
    const randomness = fromHex(SUITE_VECTOR.ikmE);

    const setupPromise = setupHpkePskSenderDeterministically({
      module,
      recipientPublicKey,
      info,
      psk,
      pskId,
      encapsulationRandomness: randomness,
    });
    // Prove every borrowed view was snapshotted before the returned promise.
    recipientPublicKey.fill(0xff);
    info.fill(0xff);
    psk.fill(0xff);
    pskId.fill(0xff);
    randomness.fill(0xff);
    const sender = await setupPromise;

    const recipientEnc = Uint8Array.from(sender.encapsulatedKey);
    const recipientSecret = Uint8Array.from(keyPair.secretKey);
    const recipientInfo = fromHex(SUITE_VECTOR.info);
    const recipientPsk = fromHex(LOCAL_PSK_VECTOR.psk);
    const recipientPskId = fromHex(LOCAL_PSK_VECTOR.pskId);
    const recipientPromise = setupHpkePskRecipient({
      module,
      encapsulatedKey: recipientEnc,
      recipientSecretKey: recipientSecret,
      info: recipientInfo,
      psk: recipientPsk,
      pskId: recipientPskId,
    });
    recipientEnc.fill(0xff);
    recipientSecret.fill(0xff);
    recipientInfo.fill(0xff);
    recipientPsk.fill(0xff);
    recipientPskId.fill(0xff);
    const recipient = await recipientPromise;

    const plaintext = fromHex(SUITE_VECTOR.plaintext);
    const firstAad = fromHex(SUITE_VECTOR.firstAad);
    const firstCiphertext = sender.context.seal(firstAad, plaintext);
    expect(firstCiphertext).toEqual(fromHex(LOCAL_PSK_VECTOR.ciphertext));
    expect(recipient.open(firstAad, firstCiphertext)).toEqual(plaintext);
    expect(sender.context.sequence).toBe(1n);
    expect(recipient.sequence).toBe(1n);

    const exported = await sender.context.exportSecret(
      fromHex(SUITE_VECTOR.exporterContext),
      32,
    );
    expect(exported).toEqual(fromHex(LOCAL_PSK_VECTOR.exportedValue));
    expect(
      await recipient.exportSecret(fromHex(SUITE_VECTOR.exporterContext), 32),
    ).toEqual(exported);

    const secondAad = fromHex(SUITE_VECTOR.secondAad);
    const secondCiphertext = sender.context.seal(secondAad, plaintext);
    const tampered = Uint8Array.from(secondCiphertext);
    tampered[tampered.length - 1] ^= 1;
    expect(recipient.open(secondAad, tampered)).toBeNull();
    expect(recipient.sequence).toBe(1n);
    expect(recipient.open(secondAad, secondCiphertext)).toEqual(plaintext);
    expect(recipient.sequence).toBe(2n);

    // Export snapshots its state before returning, so immediate destruction
    // cannot alter an already-started derivation.
    const pendingExport = sender.context.exportSecret(
      fromHex(SUITE_VECTOR.exporterContext),
      32,
    );
    sender.context.destroy();
    expect(await pendingExport).toEqual(
      fromHex(LOCAL_PSK_VECTOR.exportedValue),
    );
    expect(sender.context.destroyed).toBe(true);
    expect(() => sender.context.seal(firstAad, plaintext)).toThrow(
      "HPKE context is destroyed",
    );
    expect(() =>
      sender.context.exportSecret(fromHex(SUITE_VECTOR.exporterContext), 32),
    ).toThrow("HPKE context is destroyed");
    sender.context.destroy();

    recipient.destroy();
    expect(recipient.destroyed).toBe(true);
    expect(() => recipient.open(firstAad, firstCiphertext)).toThrow(
      "HPKE context is destroyed",
    );
    recipient.destroy();
    keyPair.destroy();
  });

  test("rejects invalid profile inputs synchronously", () => {
    const validSender = {
      module,
      recipientPublicKey: new Uint8Array(1_216),
      info: new Uint8Array(0),
      psk: new Uint8Array(32),
      pskId: new Uint8Array(32),
      encapsulationRandomness: new Uint8Array(64),
    };

    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        recipientPublicKey: new Uint8Array(1_215),
      }),
    ).toThrow("recipientPublicKey must be exactly 1216 bytes");
    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        info: "info" as unknown as Uint8Array,
      }),
    ).toThrow("info must be a Uint8Array");
    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        psk: new Uint8Array(31),
      }),
    ).toThrow("psk must be exactly 32 bytes");
    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        pskId: new Uint8Array(31),
      }),
    ).toThrow("pskId must be exactly 32 bytes");
    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        encapsulationRandomness: new Uint8Array(63),
      }),
    ).toThrow("encapsulationRandomness must be exactly 64 bytes");
    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        psk: proxiedBytes(32),
      }),
    ).toThrow("psk must be a Uint8Array");
    expect(() =>
      setupHpkePskSenderDeterministically({
        ...validSender,
        info: new Uint8Array(65_536),
      }),
    ).toThrow("HPKE info exceeds the supported length");
    expect(() =>
      setupHpkePskRecipient({
        module,
        encapsulatedKey: new Uint8Array(1_119),
        recipientSecretKey: new Uint8Array(32),
        info: new Uint8Array(0),
        psk: new Uint8Array(32),
        pskId: new Uint8Array(32),
      }),
    ).toThrow("encapsulatedKey must be exactly 1120 bytes");
    expect(() =>
      deriveHpkeRecipientKeyPair(new Uint8Array(31), module),
    ).toThrow("recipient key IKM must be exactly 32 bytes");
  });
});
