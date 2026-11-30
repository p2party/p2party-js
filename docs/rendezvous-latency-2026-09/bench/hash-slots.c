#include <sodium/crypto_hash_sha256.h>

void hash_slots(unsigned char *out, const unsigned char *input, unsigned size, unsigned count)
{
  for (unsigned i = 0; i < count; ++i)
    crypto_hash_sha256(out + i * crypto_hash_sha256_BYTES, input + i * size, size);
}
