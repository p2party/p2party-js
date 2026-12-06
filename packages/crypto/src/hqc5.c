/* HQC v5.1.0 uses SHA-3 and SHAKE internally. Compile upstream's unchanged
 * reference source in this unit to use its seed and message/salt entry points.
 * The TypeScript backend supplies independent WebCrypto randomness per call. */
#include <sodium.h>

#define randombytes p2party_hqc_randombytes
#include "vendor/hqc/src/common/hqc-kem.c"
#undef randombytes

/* Required by the upstream randomized entry points. The SDK calls only the
 * explicit-randomness wrappers below. Both paths use the host CSPRNG. */
int
p2party_hqc_randombytes(uint8_t *out, size_t length)
{
  randombytes_buf(out, length);
  return 0;
}

_Static_assert(CRYPTO_PUBLICKEYBYTES == 7237 && CRYPTO_SECRETKEYBYTES == 32
                 && CRYPTO_BYTES == 32 && CRYPTO_CIPHERTEXTBYTES == 14421,
               "HQC-5 v5.1.0 geometry changed");
_Static_assert(SEED_BYTES == 32 && PARAM_K == 32 && SALT_BYTES == 16,
               "HQC-5 v5.1.0 randomness geometry changed");

int
hqc5_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
  if (!pk || !sk || !seed) return -1;
  return hqc_kem_keygen_internal(pk, sk, seed);
}

int
hqc5_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins)
{
  if (!ct || !ss || !pk || !coins) return -1;
  return hqc_kem_encaps_internal(ss, ct, pk, coins, coins + PARAM_K);
}

int
hqc5_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
  if (!ss || !ct || !sk) return -1;
  return hqc_kem_decaps(ss, sk, ct);
}
