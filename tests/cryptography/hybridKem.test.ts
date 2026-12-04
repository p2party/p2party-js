import { describe, expect, test } from "bun:test";

import {
  HybridKemInvalidCiphertextError,
  HybridKemInvalidPublicKeyError,
  createMlKem768X25519Backend,
  MLKEM768_X25519_CIPHERTEXT_BYTES,
  MLKEM768_X25519_PUBLIC_KEY_BYTES,
  MLKEM768_X25519_RANDOM_BYTES,
  MLKEM768_X25519_SEED_BYTES,
  MLKEM768_X25519_SHARED_SECRET_BYTES,
  MLKEM768_X25519_SUITE,
  validateMlKem768X25519PublicKey,
} from "../../src/cryptography/hybridKem";
import { loadTestModule } from "../../src/cryptography/testModule";

const hexToBytes = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex, "hex"));

const sha512Hex = async (bytes: Uint8Array): Promise<string> =>
  Buffer.from(
    await globalThis.crypto.subtle.digest("SHA-512", bytes.slice().buffer),
  ).toString("hex");

const shadowByteSurfaces = (
  bytes: Uint8Array,
  claimedLength = 0,
): Uint8Array => {
  const shadowed = Uint8Array.from(bytes);
  Object.defineProperty(shadowed, "length", { value: claimedLength });
  Object.defineProperty(shadowed, Symbol.iterator, {
    value: (): never => {
      throw new Error("hostile iterator must not run");
    },
  });
  return shadowed;
};

const proxiedBytes = (length: number): Uint8Array =>
  new Proxy(new Uint8Array(length), {
    get(): never {
      throw new Error("hostile proxy surface must not run");
    },
  });

interface OfficialVector {
  readonly id: number;
  readonly seed: string;
  readonly randomness: string;
  readonly publicKeySha512: string;
  readonly ciphertextSha512: string;
  readonly sharedSecret: string;
}

/**
 * All MLKEM768-X25519 vectors from concrete-hybrid-kems-04, pinned at:
 * e76e1939fb5bec71d3d6c206de20ca2c008f1f80
 *
 * Upstream test-vectors.json SHA-256:
 * 08b47d9fe5c827f7ceb20dd10a59bc853a949d6eaf0ad835405e86d833f92bad
 *
 * Hashing ek/ct keeps this fixture compact while comparing every output byte.
 */
const OFFICIAL_VECTORS: readonly OfficialVector[] = [
  {
    id: 0,
    seed: "0000000000000000000000000000000000000000000000000000000000000000",
    randomness:
      "6464646464646464646464646464646464646464646464646464646464646464" +
      "6464646464646464646464646464646464646464646464646464646464646464",
    publicKeySha512:
      "8d53f691167986d1593de1ab638180bb4d0d143e9aaded0a7e7b6774ba2ba36a18d9f2b63cb2170edb20485256ed3837c9c8556119064106784d04da7f73d1f0",
    ciphertextSha512:
      "9a4dca2acc62705f56fc45d07473ec87eb6ceff51330ef6537b0d21ecf2e9754f5ce528d5f96fad15e449e26f62619fefb3e578379258dd6a0766007c8e61991",
    sharedSecret:
      "e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a",
  },
  {
    id: 1,
    seed: "0101010101010101010101010101010101010101010101010101010101010101",
    randomness:
      "6565656565656565656565656565656565656565656565656565656565656565" +
      "6565656565656565656565656565656565656565656565656565656565656565",
    publicKeySha512:
      "4a04eeda4545b836bae45c234fb6ea37e8cf7a8a362037565e98d59823fccc8a47afd486797d54157e57934ceb627017a0aef87f7c1eeb7216f79e4dd0b8b650",
    ciphertextSha512:
      "985e02d690fdb011544e1e067392e33c058e0270d2b31408bab11a87ff3210736a1ce680e1f90bcf9e78e7b0aeaf5610f6b0d58e33d26253e5f56d79d1ca2ac5",
    sharedSecret:
      "750300db25bff9620e893c2c6fcab9bf04d7f2e543b5b39420485626fa274908",
  },
  {
    id: 2,
    seed: "0202020202020202020202020202020202020202020202020202020202020202",
    randomness:
      "6666666666666666666666666666666666666666666666666666666666666666" +
      "6666666666666666666666666666666666666666666666666666666666666666",
    publicKeySha512:
      "6eb7a9622271e140c06d463c83af16aea1a53dca1f28a5254be3eb16f3d625e0f887b37a7a3f8507f6a5f0c64c53655db5e3c10d1ffea47f47086e33c05cce89",
    ciphertextSha512:
      "99164d4ab8c142861c63d38c965abd282521ef556657b397fc9a8683ffbc6225413cd7b523a6d91c9da0c963e8422573e427d15e9321c6d235de16b46f7aa36a",
    sharedSecret:
      "87292f18b2e7af74bb8839ddee15e832d2f4bfac14dc84f824906d951436aafa",
  },
  {
    id: 3,
    seed: "0303030303030303030303030303030303030303030303030303030303030303",
    randomness:
      "6767676767676767676767676767676767676767676767676767676767676767" +
      "6767676767676767676767676767676767676767676767676767676767676767",
    publicKeySha512:
      "3ba8dfb78eb42fe2a311ecf93ce679409c3d6996d2a88b4a1d0e2253749945c7b56d80c15c15e4b139a3c6840e8f47b50d17e75880bc88d83b62e45b8dc1f65c",
    ciphertextSha512:
      "e441a771d00ee3ea7af4de1386d416f62c47eddeea48e6e7ccd1e825209f3b2f47a2ddfd1f05d1dd50a82e6930595fc2e17556c5b8fbf1c608578f695f7b587f",
    sharedSecret:
      "38c469d91f19aeb79dbf1aaae4d1195216c86186b00a798ea3a6e544cf9c074a",
  },
  {
    id: 4,
    seed: "0404040404040404040404040404040404040404040404040404040404040404",
    randomness:
      "6868686868686868686868686868686868686868686868686868686868686868" +
      "6868686868686868686868686868686868686868686868686868686868686868",
    publicKeySha512:
      "c643aad2697996eab7d528ed9355892bae07fd94ea9b94f0a0e6b6173d71444be5732cbdb47263a7c83f96f6d3a2a8103e5156909302546ddc93b79de9904b72",
    ciphertextSha512:
      "f7c5514484de7b98a0ddf1b1edeff4fc4062abcf9401454bef88e31726fdec2e1e5dee8dbf94bfa396c5307801dc3b4810db28ea0b0117ccf5556b6ad2874222",
    sharedSecret:
      "a638747e2b93607e6a651d528435afe07e8733ccd150507b96b639f6ff4a10ee",
  },
  {
    id: 5,
    seed: "0505050505050505050505050505050505050505050505050505050505050505",
    randomness:
      "6969696969696969696969696969696969696969696969696969696969696969" +
      "6969696969696969696969696969696969696969696969696969696969696969",
    publicKeySha512:
      "ddd89f1709ba9b85804f752cf4a340049c3fc2f070a23bac1c24059d56fce7a92e7d7b7a6d90ee8e1c3e456cdebdeff09b0bde280aa21b7b9b63742bf8609abc",
    ciphertextSha512:
      "90df1e8f359da61b3f93cc5454fdf66bfab3c44d91e835b5c61742bac27f76a6b5b8f435ae40d7f21e7d51dec937aed9fc73a0cc109c050053866f1b77e220aa",
    sharedSecret:
      "0594af7fe7a398ffe68f37a9f73506d6a3f7fd82b24e26f4b93269684ed47172",
  },
  {
    id: 6,
    seed: "0606060606060606060606060606060606060606060606060606060606060606",
    randomness: "6a".repeat(64),
    publicKeySha512:
      "a479a46633c07a1100461207e37873c094f53b0c510a9161e22c0ec2d722b6cd800a9cc7c3ac8268775d603897542743a8f98f0c8b85f412d32c1ace58b66cfd",
    ciphertextSha512:
      "45360454675c754eef8466e9153130ac4339f42caad6de4443090cbf9d5547a6cecd68f152489e6cebf58ce0d2fff8dd6350d96cf53329e3e6cc1d1b59bb2886",
    sharedSecret:
      "d11018de4d36cb4544612190b4613a7b76c703fc4cb782fb26de49adde017e97",
  },
  {
    id: 7,
    seed: "0707070707070707070707070707070707070707070707070707070707070707",
    randomness: "6b".repeat(64),
    publicKeySha512:
      "808a12bf5c3c6eb745dcaf44432e0a1bae86c97474db53eba093ceb11323942579bbad41ea9ad79e55bac6fa68d053c1067843c9dd95c84cba55b40a65743e52",
    ciphertextSha512:
      "9598ebbc4acd1f73f8497a18ae09f09d1e370899fd33ac0fd939b716d5bfe82dc8bb7b44fcd929dd6fe657d16d1d04893ef5072bbb0dc087a02e6823dfa1de50",
    sharedSecret:
      "eae6cff2b4d6971efa91c6333986693db4f5c46207af27ce6f5964c0eb4aef50",
  },
  {
    id: 8,
    seed: "0808080808080808080808080808080808080808080808080808080808080808",
    randomness: "6c".repeat(64),
    publicKeySha512:
      "b9054cd589d4a850a404a1fc6fe07c343dc85417554b2488020927c147221e3c25c391751774c8ba810c8fa839a68fac7cc6558a04339b572f3c1932581a6e8a",
    ciphertextSha512:
      "2b775d23e1fb1878334ba34d2909fd4f73dfdf51108a8cfe110f7dce22e15773f53a4ea0dd0f58c099e70c694a357d2b882296d50799ef9afdee167696f636c7",
    sharedSecret:
      "83ec9c8227c5306cb0e60bdf12678a5de9e24fe51855290a64f49e9795415661",
  },
  {
    id: 9,
    seed: "0909090909090909090909090909090909090909090909090909090909090909",
    randomness: "6d".repeat(64),
    publicKeySha512:
      "1fe14f1837320e0308e7cceee41fd1ecef1aee8ce4f57f61304559f3cf6d8e51aa8d9fd9744d968df7f567eec83307329e762ec58b6e1a850f825a90657ff48d",
    ciphertextSha512:
      "4de498bfca685e0d2426795d0893121d9bb9d860883b274ddf371ad36707d277ee2c0e8b59fc7b32e47b6d22d55b3fb6ae1e41367902bb859ef920ea1ab35c0a",
    sharedSecret:
      "d1b5f13316ff420d4ca22c9a8e3f93d27f735d1da53ebc979cce23f9747e3261",
  },
];

describe("MLKEM768-X25519", () => {
  test("freezes the draft-04 suite geometry", () => {
    expect(MLKEM768_X25519_SUITE.specification).toBe(
      "draft-irtf-cfrg-concrete-hybrid-kems-04",
    );
    expect(MLKEM768_X25519_SEED_BYTES).toBe(32);
    expect(MLKEM768_X25519_PUBLIC_KEY_BYTES).toBe(1_216);
    expect(MLKEM768_X25519_CIPHERTEXT_BYTES).toBe(1_120);
    expect(MLKEM768_X25519_SHARED_SECRET_BYTES).toBe(32);
    expect(MLKEM768_X25519_RANDOM_BYTES).toBe(64);
  });

  test("validates both components of a peer hybrid public key", async () => {
    const module = await loadTestModule();
    const backend = createMlKem768X25519Backend(module);
    const keyPair = await backend.deriveKeyPair(
      hexToBytes(OFFICIAL_VECTORS[0].seed),
    );
    const nonCanonicalMlKem = Uint8Array.from(keyPair.publicKey);
    nonCanonicalMlKem.fill(0xff, 0, 3);
    const lowOrderX25519 = Uint8Array.from(keyPair.publicKey);
    lowOrderX25519.fill(0, 1_184);

    expect(() =>
      validateMlKem768X25519PublicKey(keyPair.publicKey, module),
    ).not.toThrow();
    expect(() =>
      validateMlKem768X25519PublicKey(nonCanonicalMlKem, module),
    ).toThrow(HybridKemInvalidPublicKeyError);
    expect(() =>
      validateMlKem768X25519PublicKey(lowOrderX25519, module),
    ).toThrow(HybridKemInvalidPublicKeyError);

    const brokenModule = new Proxy(module, {
      get(target, property, receiver) {
        if (property === "_x25519_dh")
          return (): never => {
            throw new Error("injected X25519 module failure");
          };
        return Reflect.get(target, property, receiver) as unknown;
      },
    });
    expect(() =>
      validateMlKem768X25519PublicKey(keyPair.publicKey, brokenModule),
    ).toThrow("injected X25519 module failure");
    expect(() =>
      validateMlKem768X25519PublicKey(nonCanonicalMlKem, brokenModule),
    ).toThrow(HybridKemInvalidPublicKeyError);
    keyPair.destroy();
  });

  test("matches every pinned official keygen, encapsulation, and decapsulation vector", async () => {
    const backend = createMlKem768X25519Backend(await loadTestModule());

    for (const vector of OFFICIAL_VECTORS) {
      const seed = hexToBytes(vector.seed);
      const randomness = hexToBytes(vector.randomness);
      const expectedSharedSecret = hexToBytes(vector.sharedSecret);
      const keyPair = await backend.deriveKeyPair(seed);
      const encapsulation = await backend.encapsulateDeterministically(
        keyPair.publicKey,
        randomness,
      );
      const decapsulation = await backend.decapsulate(
        encapsulation.ciphertext,
        keyPair.secretKey,
      );

      expect(keyPair.secretKey, `vector ${String(vector.id)} dk`).toEqual(seed);
      expect(
        await sha512Hex(keyPair.publicKey),
        `vector ${String(vector.id)} ek`,
      ).toBe(vector.publicKeySha512);
      expect(
        await sha512Hex(encapsulation.ciphertext),
        `vector ${String(vector.id)} ct`,
      ).toBe(vector.ciphertextSha512);
      expect(
        encapsulation.sharedSecret,
        `vector ${String(vector.id)} ss encaps`,
      ).toEqual(expectedSharedSecret);
      expect(
        decapsulation.sharedSecret,
        `vector ${String(vector.id)} ss decaps`,
      ).toEqual(expectedSharedSecret);
      expect(seed).toEqual(hexToBytes(vector.seed));
      expect(randomness).toEqual(hexToBytes(vector.randomness));

      decapsulation.destroy();
      encapsulation.destroy();
      keyPair.destroy();
    }
  });

  test("snapshots every borrowed deterministic input before yielding", async () => {
    const vector = OFFICIAL_VECTORS[0];
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const seed = hexToBytes(vector.seed);
    const keyPairPromise = backend.deriveKeyPair(seed);
    seed.fill(0xff);
    const keyPair = await keyPairPromise;
    expect(await sha512Hex(keyPair.publicKey)).toBe(vector.publicKeySha512);

    const publicKey = Uint8Array.from(keyPair.publicKey);
    const randomness = hexToBytes(vector.randomness);
    const encapsulationPromise = backend.encapsulateDeterministically(
      publicKey,
      randomness,
    );
    publicKey.fill(0xff);
    randomness.fill(0xff);
    const encapsulation = await encapsulationPromise;
    expect(await sha512Hex(encapsulation.ciphertext)).toBe(
      vector.ciphertextSha512,
    );

    const ciphertext = Uint8Array.from(encapsulation.ciphertext);
    const secretKey = Uint8Array.from(keyPair.secretKey);
    const decapsulationPromise = backend.decapsulate(ciphertext, secretKey);
    ciphertext.fill(0xff);
    secretKey.fill(0xff);
    const decapsulation = await decapsulationPromise;
    expect(decapsulation.sharedSecret).toEqual(hexToBytes(vector.sharedSecret));

    decapsulation.destroy();
    encapsulation.destroy();
    keyPair.destroy();
  });

  test("random key generation and encapsulation round trip", async () => {
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const keyPair = await backend.generateKeyPair();
    const encapsulation = await backend.encapsulate(keyPair.publicKey);
    const decapsulation = await backend.decapsulate(
      encapsulation.ciphertext,
      keyPair.secretKey,
    );

    expect(keyPair.publicKey).toHaveLength(1_216);
    expect(keyPair.secretKey).toHaveLength(32);
    expect(encapsulation.ciphertext).toHaveLength(1_120);
    expect(encapsulation.sharedSecret).toHaveLength(32);
    expect(decapsulation.sharedSecret).toEqual(encapsulation.sharedSecret);

    decapsulation.destroy();
    encapsulation.destroy();
    keyPair.destroy();
  });

  test("rejects wrong types and non-exact lengths synchronously", async () => {
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const publicKey = new Uint8Array(1_216);
    const ciphertext = new Uint8Array(1_120);
    const secretKey = new Uint8Array(32);
    const randomness = new Uint8Array(64);

    expect(() =>
      backend.deriveKeyPair("seed" as unknown as Uint8Array),
    ).toThrow("seed must be a Uint8Array");
    expect(() => backend.deriveKeyPair(new Uint8Array(31))).toThrow(
      "seed must be exactly 32 bytes",
    );
    expect(() => backend.encapsulate(new Uint8Array(1_215))).toThrow(
      "public key must be exactly 1216 bytes",
    );
    expect(() =>
      backend.encapsulateDeterministically(publicKey, new Uint8Array(63)),
    ).toThrow("encapsulation randomness must be exactly 64 bytes");
    expect(() => backend.decapsulate(new Uint8Array(1_119), secretKey)).toThrow(
      "ciphertext must be exactly 1120 bytes",
    );
    expect(() => backend.decapsulate(ciphertext, new Uint8Array(31))).toThrow(
      "secret key must be exactly 32 bytes",
    );

    expect(publicKey).toEqual(new Uint8Array(1_216));
    expect(ciphertext).toEqual(new Uint8Array(1_120));
    expect(secretKey).toEqual(new Uint8Array(32));
    expect(randomness).toEqual(new Uint8Array(64));
  });

  test("rejects proxied byte inputs synchronously", async () => {
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const publicKey = new Uint8Array(MLKEM768_X25519_PUBLIC_KEY_BYTES);
    const ciphertext = new Uint8Array(MLKEM768_X25519_CIPHERTEXT_BYTES);
    const secretKey = new Uint8Array(MLKEM768_X25519_SEED_BYTES);

    expect(() =>
      backend.deriveKeyPair(proxiedBytes(MLKEM768_X25519_SEED_BYTES)),
    ).toThrow("seed must be a Uint8Array");
    expect(() =>
      backend.encapsulate(proxiedBytes(MLKEM768_X25519_PUBLIC_KEY_BYTES)),
    ).toThrow("public key must be a Uint8Array");
    expect(() =>
      backend.encapsulateDeterministically(
        publicKey,
        proxiedBytes(MLKEM768_X25519_RANDOM_BYTES),
      ),
    ).toThrow("encapsulation randomness must be a Uint8Array");
    expect(() =>
      backend.decapsulate(
        proxiedBytes(MLKEM768_X25519_CIPHERTEXT_BYTES),
        secretKey,
      ),
    ).toThrow("ciphertext must be a Uint8Array");
    expect(() =>
      backend.decapsulate(ciphertext, proxiedBytes(MLKEM768_X25519_SEED_BYTES)),
    ).toThrow("secret key must be a Uint8Array");

    expect(publicKey).toEqual(new Uint8Array(MLKEM768_X25519_PUBLIC_KEY_BYTES));
    expect(ciphertext).toEqual(
      new Uint8Array(MLKEM768_X25519_CIPHERTEXT_BYTES),
    );
    expect(secretKey).toEqual(new Uint8Array(MLKEM768_X25519_SEED_BYTES));
  });

  test("uses intrinsic bytes despite shadowed length and iteration", async () => {
    const vector = OFFICIAL_VECTORS[0];
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const keyPair = await backend.deriveKeyPair(
      shadowByteSurfaces(hexToBytes(vector.seed), 1_000),
    );
    expect(await sha512Hex(keyPair.publicKey)).toBe(vector.publicKeySha512);

    const deterministic = await backend.encapsulateDeterministically(
      shadowByteSurfaces(keyPair.publicKey),
      shadowByteSurfaces(hexToBytes(vector.randomness), 1_000),
    );
    expect(await sha512Hex(deterministic.ciphertext)).toBe(
      vector.ciphertextSha512,
    );

    const decapsulation = await backend.decapsulate(
      shadowByteSurfaces(deterministic.ciphertext),
      shadowByteSurfaces(keyPair.secretKey, 1_000),
    );
    expect(decapsulation.sharedSecret).toEqual(hexToBytes(vector.sharedSecret));

    const random = await backend.encapsulate(
      shadowByteSurfaces(keyPair.publicKey, 1_000),
    );
    const randomDecapsulation = await backend.decapsulate(
      random.ciphertext,
      keyPair.secretKey,
    );
    expect(randomDecapsulation.sharedSecret).toEqual(random.sharedSecret);

    randomDecapsulation.destroy();
    random.destroy();
    decapsulation.destroy();
    deterministic.destroy();
    keyPair.destroy();
  });

  test("destroy is idempotent and wipes every returned secret", async () => {
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const keyPair = await backend.generateKeyPair();
    const encapsulation = await backend.encapsulate(keyPair.publicKey);
    const decapsulation = await backend.decapsulate(
      encapsulation.ciphertext,
      keyPair.secretKey,
    );

    keyPair.destroy();
    keyPair.destroy();
    encapsulation.destroy();
    encapsulation.destroy();
    decapsulation.destroy();
    decapsulation.destroy();

    expect(keyPair.destroyed).toBe(true);
    expect(encapsulation.destroyed).toBe(true);
    expect(decapsulation.destroyed).toBe(true);
    expect(keyPair.secretKey.every((byte) => byte === 0)).toBe(true);
    expect(encapsulation.sharedSecret.every((byte) => byte === 0)).toBe(true);
    expect(decapsulation.sharedSecret.every((byte) => byte === 0)).toBe(true);
  });

  test("rejects low-order X25519 recipient keys and attacker ciphertexts", async () => {
    const backend = createMlKem768X25519Backend(await loadTestModule());
    const vector = OFFICIAL_VECTORS[0];
    const keyPair = await backend.deriveKeyPair(hexToBytes(vector.seed));
    const randomness = hexToBytes(vector.randomness);
    const encapsulation = await backend.encapsulateDeterministically(
      keyPair.publicKey,
      randomness,
    );

    for (const lowOrderU of [0, 1] as const) {
      const invalidPublicKey = Uint8Array.from(keyPair.publicKey);
      invalidPublicKey.fill(0, 1_184);
      invalidPublicKey[1_184] = lowOrderU;
      await expect(
        backend.encapsulateDeterministically(
          invalidPublicKey,
          hexToBytes(vector.randomness),
        ),
      ).rejects.toThrow("x25519_dh failed (identity point)");

      const invalidCiphertext = Uint8Array.from(encapsulation.ciphertext);
      invalidCiphertext.fill(0, 1_088);
      invalidCiphertext[1_088] = lowOrderU;
      await expect(
        backend.decapsulate(invalidCiphertext, keyPair.secretKey),
      ).rejects.toThrow(HybridKemInvalidCiphertextError);
    }

    encapsulation.destroy();
    keyPair.destroy();
  });
});
