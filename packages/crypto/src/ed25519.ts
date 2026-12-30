import memory from "./memory";

// import libcrypto from "./libcrypto";
import { wasmLoader } from "./wasmLoader";

import {
  crypto_sign_ed25519_PUBLICKEYBYTES,
  crypto_sign_ed25519_SECRETKEYBYTES,
  crypto_sign_ed25519_SEEDBYTES,
  crypto_sign_ed25519_BYTES,
} from "./interfaces";

import { zeroFree } from "./zeroFree";

import { fillRandomBytesInto } from "./random";

import type { SignKeyPair } from "./interfaces";
import type { LibCrypto } from "./libcrypto";

export const newKeyPair = async (module?: LibCrypto): Promise<SignKeyPair> => {
  const wasmMemory = module?.wasmMemory ?? memory.newKeyPairMemory();

  // const cryptoModule = module ?? (await libcrypto({ wasmMemory }));
  const cryptoModule = module ?? (await wasmLoader(wasmMemory));

  const ptr1 = cryptoModule._malloc(crypto_sign_ed25519_PUBLICKEYBYTES);
  const publicKey = new Uint8Array(
    wasmMemory.buffer,
    ptr1,
    crypto_sign_ed25519_PUBLICKEYBYTES,
  );

  const ptr2 = cryptoModule._malloc(crypto_sign_ed25519_SECRETKEYBYTES);
  const secretKey = new Uint8Array(
    wasmMemory.buffer,
    ptr2,
    crypto_sign_ed25519_SECRETKEYBYTES,
  );

  const ptr3 = cryptoModule._malloc(crypto_sign_ed25519_SEEDBYTES);
  const seedBytes = new Uint8Array(
    wasmMemory.buffer,
    ptr3,
    crypto_sign_ed25519_SEEDBYTES,
  );
  try {
    fillRandomBytesInto(seedBytes);

    const result = cryptoModule._keypair_from_seed(
      publicKey.byteOffset,
      secretKey.byteOffset,
      seedBytes.byteOffset,
    );
    if (result !== 0) throw new Error("An unexpected error occured.");

    return {
      publicKey: Uint8Array.from(publicKey),
      secretKey: Uint8Array.from(secretKey),
    };
  } finally {
    cryptoModule._free(ptr1);
    zeroFree(cryptoModule, secretKey);
    zeroFree(cryptoModule, seedBytes);
  }
};

export const keyPairFromSeed = async (
  seed: Uint8Array,
  module?: LibCrypto,
): Promise<SignKeyPair> => {
  if (seed.length !== crypto_sign_ed25519_SEEDBYTES)
    throw new Error(
      `Ed25519 seed must be ${String(crypto_sign_ed25519_SEEDBYTES)} bytes`,
    );
  const wasmMemory = module?.wasmMemory ?? memory.keyPairFromSeedMemory();

  // const cryptoModule = module ?? (await libcrypto({ wasmMemory }));
  const cryptoModule = module ?? (await wasmLoader(wasmMemory));

  const ptr1 = cryptoModule._malloc(crypto_sign_ed25519_PUBLICKEYBYTES);
  const publicKey = new Uint8Array(
    wasmMemory.buffer,
    ptr1,
    crypto_sign_ed25519_PUBLICKEYBYTES,
  );

  const ptr2 = cryptoModule._malloc(crypto_sign_ed25519_SECRETKEYBYTES);
  const secretKey = new Uint8Array(
    wasmMemory.buffer,
    ptr2,
    crypto_sign_ed25519_SECRETKEYBYTES,
  );

  const ptr3 = cryptoModule._malloc(crypto_sign_ed25519_SEEDBYTES);
  const seedBytes = new Uint8Array(
    wasmMemory.buffer,
    ptr3,
    crypto_sign_ed25519_SEEDBYTES,
  );
  try {
    seedBytes.set(seed);

    const result = cryptoModule._keypair_from_seed(
      publicKey.byteOffset,
      secretKey.byteOffset,
      seedBytes.byteOffset,
    );
    if (result !== 0) throw new Error("An unexpected error occured.");

    return {
      publicKey: Uint8Array.from(publicKey),
      secretKey: Uint8Array.from(secretKey),
    };
  } finally {
    cryptoModule._free(ptr1);
    zeroFree(cryptoModule, secretKey);
    zeroFree(cryptoModule, seedBytes);
  }
};

export const keyPairFromSecretKey = async (
  secretKey: Uint8Array,
  module?: LibCrypto,
): Promise<SignKeyPair> => {
  if (secretKey.length !== crypto_sign_ed25519_SECRETKEYBYTES)
    throw new Error(
      `Ed25519 secret key must be ${String(crypto_sign_ed25519_SECRETKEYBYTES)} bytes`,
    );
  const wasmMemory = module?.wasmMemory ?? memory.keyPairFromSecretKeyMemory();

  // const cryptoModule = module ?? (await libcrypto({ wasmMemory }));
  const cryptoModule = module ?? (await wasmLoader(wasmMemory));

  const ptr1 = cryptoModule._malloc(crypto_sign_ed25519_PUBLICKEYBYTES);
  const pk = new Uint8Array(
    wasmMemory.buffer,
    ptr1,
    crypto_sign_ed25519_PUBLICKEYBYTES,
  );

  const ptr2 = cryptoModule._malloc(crypto_sign_ed25519_SECRETKEYBYTES);
  const sk = new Uint8Array(
    wasmMemory.buffer,
    ptr2,
    crypto_sign_ed25519_SECRETKEYBYTES,
  );
  sk.set(secretKey);

  try {
    const result = cryptoModule._keypair_from_secret_key(
      pk.byteOffset,
      sk.byteOffset,
    );
    if (result !== 0) throw new Error("Could not derive Ed25519 public key");
    return {
      publicKey: Uint8Array.from(pk),
      secretKey,
    };
  } finally {
    cryptoModule._free(ptr1);
    zeroFree(cryptoModule, sk);
  }
};

/**
 * @function
 * Returns the signature of the data provided.
 */
export const sign = async (
  message: Uint8Array,
  secretKey: Uint8Array,
  module?: LibCrypto,
): Promise<Uint8Array> => {
  if (secretKey.length !== crypto_sign_ed25519_SECRETKEYBYTES)
    throw new Error(
      `Ed25519 secret key must be ${String(crypto_sign_ed25519_SECRETKEYBYTES)} bytes`,
    );
  const messageLen = message.length;

  const wasmMemory = module ? module.wasmMemory : memory.signMemory(messageLen);

  // const cryptoModule = module ?? (await libcrypto({ wasmMemory }));
  const cryptoModule = module ?? (await wasmLoader(wasmMemory));

  const ptr1 = cryptoModule._malloc(
    Math.max(messageLen * Uint8Array.BYTES_PER_ELEMENT, 1),
  );
  const dataArray = new Uint8Array(
    wasmMemory.buffer,
    ptr1,
    messageLen * Uint8Array.BYTES_PER_ELEMENT,
  );
  const ptr2 = cryptoModule._malloc(crypto_sign_ed25519_BYTES);
  const signature = new Uint8Array(
    wasmMemory.buffer,
    ptr2,
    crypto_sign_ed25519_BYTES,
  );

  const ptr3 = cryptoModule._malloc(crypto_sign_ed25519_SECRETKEYBYTES);
  const sk = new Uint8Array(
    wasmMemory.buffer,
    ptr3,
    crypto_sign_ed25519_SECRETKEYBYTES,
  );
  try {
    dataArray.set(message);
    sk.set(secretKey);
    const result = cryptoModule._sign(
      messageLen,
      dataArray.byteOffset,
      sk.byteOffset,
      signature.byteOffset,
    );
    if (result !== 0) throw new Error("Could not sign with Ed25519");
    return Uint8Array.from(signature);
  } finally {
    cryptoModule._free(ptr1);
    cryptoModule._free(ptr2);
    zeroFree(cryptoModule, sk);
  }
};

export const verify = async (
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  module?: LibCrypto,
): Promise<boolean> => {
  if (signature.length !== crypto_sign_ed25519_BYTES)
    throw new Error(
      `Ed25519 signature must be ${String(crypto_sign_ed25519_BYTES)} bytes`,
    );
  if (publicKey.length !== crypto_sign_ed25519_PUBLICKEYBYTES)
    throw new Error(
      `Ed25519 public key must be ${String(crypto_sign_ed25519_PUBLICKEYBYTES)} bytes`,
    );
  const len = message.length;

  const wasmMemory = module ? module.wasmMemory : memory.verifyMemory(len);

  // const cryptoModule = module ?? (await libcrypto({ wasmMemory }));
  const cryptoModule = module ?? (await wasmLoader(wasmMemory));

  const ptr1 = cryptoModule._malloc(
    Math.max(len * Uint8Array.BYTES_PER_ELEMENT, 1),
  );
  const dataArray = new Uint8Array(
    wasmMemory.buffer,
    ptr1,
    len * Uint8Array.BYTES_PER_ELEMENT,
  );
  const ptr2 = cryptoModule._malloc(crypto_sign_ed25519_BYTES);
  const sig = new Uint8Array(
    wasmMemory.buffer,
    ptr2,
    crypto_sign_ed25519_BYTES,
  );
  const ptr3 = cryptoModule._malloc(crypto_sign_ed25519_PUBLICKEYBYTES);
  const key = new Uint8Array(
    wasmMemory.buffer,
    ptr3,
    crypto_sign_ed25519_PUBLICKEYBYTES,
  );
  try {
    dataArray.set(message);
    sig.set(signature);
    key.set(publicKey);
    const result = cryptoModule._verify(
      len,
      dataArray.byteOffset,
      key.byteOffset,
      sig.byteOffset,
    );

    return result === 0;
  } finally {
    cryptoModule._free(ptr1);
    cryptoModule._free(ptr2);
    cryptoModule._free(ptr3);
  }
};
