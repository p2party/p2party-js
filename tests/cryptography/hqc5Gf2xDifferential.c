/* Differential driver for src/cryptography/hqc5_gf2x.c against upstream HQC
 * v5.1.0 src/ref/gf2x.c. The test compiles the reference with
 * -Dvect_mul=vect_mul_ref and links both. It builds this file natively, where
 * main() prints the mismatch count, and to WebAssembly, where the test calls
 * run() directly. */
#include <stdint.h>
#include <string.h>

#include "parameters.h"

void vect_mul(uint64_t *o, const uint64_t *a1, const uint64_t *a2);
void vect_mul_ref(uint64_t *o, const uint64_t *a1, const uint64_t *a2);

#define WORDS VEC_N_SIZE_64
#define TOP BITMASK(PARAM_N, 64)

static uint64_t state[4];

static uint64_t
rotl(uint64_t x, int k)
{
  return (x << k) | (x >> (64 - k));
}

/* xoshiro256** */
static uint64_t
next(void)
{
  const uint64_t result = rotl(state[1] * 5, 7) * 9, t = state[1] << 17;
  state[2] ^= state[0];
  state[3] ^= state[1];
  state[1] ^= state[2];
  state[0] ^= state[3];
  state[2] ^= t;
  state[3] = rotl(state[3], 45);
  return result;
}

static void
dense(uint64_t *v)
{
  for (size_t i = 0; i < WORDS; i++) v[i] = next();
  v[WORDS - 1] &= TOP;
}

static void
sparse(uint64_t *v, uint32_t weight)
{
  memset(v, 0, WORDS * sizeof(uint64_t));
  for (uint32_t i = 0; i < weight; i++)
    {
      const uint32_t bit = (uint32_t)(next() % PARAM_N);
      v[bit / 64] |= UINT64_C(1) << (bit % 64);
    }
}

static void
ones(uint64_t *v)
{
  memset(v, 0xff, WORDS * sizeof(uint64_t));
  v[WORDS - 1] &= TOP;
}

static void
single(uint64_t *v, uint32_t bit)
{
  memset(v, 0, WORDS * sizeof(uint64_t));
  v[bit / 64] |= UINT64_C(1) << (bit % 64);
}

static uint64_t a[WORDS], b[WORDS], fast[WORDS], ref[WORDS];

/* Returns the number of operand pairs whose products differ. Kind 7 also
 * checks that the output may alias an operand, as it may upstream. */
uint32_t
run(uint32_t iterations, uint32_t seed)
{
  uint32_t mismatches = 0;

  state[0] = UINT64_C(0x9e3779b97f4a7c15) ^ seed;
  state[1] = UINT64_C(0xbf58476d1ce4e5b9);
  state[2] = UINT64_C(0x94d049bb133111eb);
  state[3] = UINT64_C(0x2545f4914f6cdd1d);
  for (int i = 0; i < 16; i++) next();

  for (uint32_t it = 0; it < iterations; it++)
    {
      switch (it % 8)
        {
        case 0:
          dense(a);
          dense(b);
          break;
        case 1: /* HQC's own shapes: a secret fixed-weight vector times h */
          sparse(a, PARAM_OMEGA_R);
          dense(b);
          break;
        case 2:
          sparse(a, PARAM_OMEGA);
          dense(b);
          break;
        case 3:
          dense(a);
          sparse(b, 1 + (uint32_t)(next() % 400));
          break;
        case 4:
          ones(a);
          if (it % 16 == 4)
            memset(b, 0, sizeof b);
          else
            ones(b);
          break;
        case 5: /* extreme single bits, exercising the wrap mod X^n - 1 */
          single(a, (it / 8) % 2 ? PARAM_N - 1 : 0);
          single(b, (uint32_t)(next() % PARAM_N));
          if (it % 32 == 13) single(b, PARAM_N - 1);
          break;
        case 6:
          sparse(a, 1 + (uint32_t)(next() % 64));
          sparse(b, 1 + (uint32_t)(next() % 64));
          break;
        default:
          dense(a);
          dense(b);
          memcpy(fast, a, sizeof a);
          vect_mul_ref(ref, a, b);
          vect_mul(fast, fast, b);
          if (memcmp(fast, ref, sizeof ref)) mismatches++;
          continue;
        }
      vect_mul(fast, a, b);
      vect_mul_ref(ref, a, b);
      if (memcmp(fast, ref, sizeof ref)) mismatches++;
    }
  return mismatches;
}

#ifndef __EMSCRIPTEN__
#include <stdio.h>
#include <stdlib.h>

int
main(int argc, char **argv)
{
  const uint32_t iterations = argc > 1 ? (uint32_t)strtoul(argv[1], 0, 10) : 400;
  const uint32_t seed = argc > 2 ? (uint32_t)strtoul(argv[2], 0, 10) : 1;
  printf("%u\n", run(iterations, seed));
  return 0;
}
#endif
