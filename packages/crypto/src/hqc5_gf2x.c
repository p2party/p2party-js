/* p2party replacement for HQC v5.1.0 src/ref/gf2x.c (vect_mul).
 *
 * The SDK compiles this file instead of the vendored ref/gf2x.c, which stays
 * byte-for-byte upstream under its pinned source-tree digest. The interface
 * and the result are identical: o = a1 * a2 mod (X^PARAM_N - 1) over GF(2),
 * for dense operands of VEC_N_SIZE_64 words. Only the multiplication
 * algorithm differs.
 *
 * Upstream runs Karatsuba down to 16 words, then a schoolbook that walks every
 * bit of one operand with a mask. Here Karatsuba stops at 8 words and the base
 * case multiplies whole 64-bit words with ordinary integer multiplication "with
 * holes" (the technique of BearSSL's ghash_ctmul64): each operand is split into
 * four masks that keep every fourth bit, so the integer product of two masked
 * words holds the carry-less product in every fourth bit position, with the
 * carries confined to the three bits between them. Sixteen such products give
 * the low 64 bits of a 64 x 64 carry-less product; the same on bit-reversed
 * operands gives the high 64 bits. Products along one output diagonal are
 * XOR-accumulated before masking, which is exact because masking commutes with
 * XOR, so each output word pays one mask and one reversal.
 *
 * Why the hole arithmetic is exact. In x_p * y_q (bits of x at p mod 4, of y at
 * q mod 4) every term lands at a position k with k = p + q mod 4. Within the
 * low 64 bits at most 15 terms meet at a position below 60, and at most 16 at
 * 60..63. Summed as integers, the terms at the class positions below k total
 * at most the sum of 15 * 2^m over those positions m = k - 4, k - 8, ..., which
 * is less than 2^k, so no carry reaches a position of the same class. A count
 * of 16 at 60..63 carries past bit 63 and is discarded. Every bit of the
 * wanted class therefore equals the XOR of its terms.
 *
 * Constant-time argument.
 *  - No branch, loop bound or memory address depends on operand data. Loop
 *    bounds, Karatsuba split points, the base-case size dispatch and every
 *    array index are functions of the public length (VEC_N_SIZE_64 = 901) and
 *    loop counters only. There are no tables.
 *  - Operand data flows only through AND, XOR, OR, shifts by constant amounts
 *    and 64-bit integer multiplication. WebAssembly compiles these to the
 * host's native instructions. Integer multiplication is data-independent on the
 *    64-bit CPUs that run browsers (x86-64, AArch64; AArch64 lists MUL among
 *    its data-independent-timing instructions) and on the ARMv7-A cores that
 *    emulate i64.mul with UMULL. libsodium's X25519 and Ed25519 field
 *    arithmetic in this same module relies on the same property. Cores with
 *    early-terminating multipliers (some microcontrollers) are not a target.
 *  - The operands are not assumed public or secret in either position, so the
 *    argument does not depend on how HQC calls vect_mul.
 *  - Secret-derived intermediates on the stack (bit-reversed copies, Karatsuba
 *    sums and partial products, the unreduced product) are wiped with
 *    upstream's memset_zero before returning. Upstream leaves its 115 KiB
 *    Karatsuba buffer unwiped.
 *
 * Equivalence. tests/cryptography/hqc5Gf2x.test.ts compares this file against
 * the vendored ref/gf2x.c on random dense, sparse and edge-case operands, both
 * compiled natively and to WebAssembly, and checks upstream's v5.1.0 KAT plus a
 * chain of KEM vectors produced by the reference build.
 */

#include <stddef.h>
#include <stdint.h>

#include "crypto_memset.h"
#include "gf2x.h"
#include "parameters.h"

/* Karatsuba recursion on 901 words reaches 7 and 8 words after seven halvings;
 * measured fastest in WebAssembly among the reachable cut-offs 2, 4, 8, 15. */
#define BASE_WORDS 8

/* The Karatsuba buffer needs 4 * ceil(n / 2) words per level; summed over the
 * levels that is less than 4 * n + 4 * depth, far below this bound. */
#define TMP_WORDS (8 * VEC_N_SIZE_64)

#define M0 UINT64_C(0x1111111111111111)
#define M1 UINT64_C(0x2222222222222222)
#define M2 UINT64_C(0x4444444444444444)
#define M3 UINT64_C(0x8888888888888888)

static inline uint64_t
rev64(uint64_t x)
{
  x = ((x >> 1) & UINT64_C(0x5555555555555555))
      | ((x & UINT64_C(0x5555555555555555)) << 1);
  x = ((x >> 2) & UINT64_C(0x3333333333333333))
      | ((x & UINT64_C(0x3333333333333333)) << 2);
  x = ((x >> 4) & UINT64_C(0x0F0F0F0F0F0F0F0F))
      | ((x & UINT64_C(0x0F0F0F0F0F0F0F0F)) << 4);
  x = ((x >> 8) & UINT64_C(0x00FF00FF00FF00FF))
      | ((x & UINT64_C(0x00FF00FF00FF00FF)) << 8);
  x = ((x >> 16) & UINT64_C(0x0000FFFF0000FFFF))
      | ((x & UINT64_C(0x0000FFFF0000FFFF)) << 16);
  return (x >> 32) | (x << 32);
}

/* Accumulate the four hole classes of the integer products x * y. Only the
 * class bits of each sum are meaningful; the caller masks them. */
#define HOLE_PRODUCTS(c0, c1, c2, c3, x, y)                                    \
  do                                                                           \
  {                                                                            \
    const uint64_t x0_ = (x) & M0, x1_ = (x) & M1, x2_ = (x) & M2,             \
                   x3_ = (x) & M3;                                             \
    const uint64_t y0_ = (y) & M0, y1_ = (y) & M1, y2_ = (y) & M2,             \
                   y3_ = (y) & M3;                                             \
    c0 ^= (x0_ * y0_) ^ (x1_ * y3_) ^ (x2_ * y2_) ^ (x3_ * y1_);               \
    c1 ^= (x0_ * y1_) ^ (x1_ * y0_) ^ (x2_ * y3_) ^ (x3_ * y2_);               \
    c2 ^= (x0_ * y2_) ^ (x1_ * y1_) ^ (x2_ * y0_) ^ (x3_ * y3_);               \
    c3 ^= (x0_ * y3_) ^ (x1_ * y2_) ^ (x2_ * y1_) ^ (x3_ * y0_);               \
  } while (0)

/* r[0 .. 2n) = a * b for n <= BASE_WORDS words, by product diagonals. The low
 * half of a_i * b_j lands in word i + j and the high half in word i + j + 1. */
static inline __attribute__((always_inline)) void
base_mul_n(uint64_t *r, const uint64_t *a, const uint64_t *b, const size_t n)
{
  uint64_t ar[BASE_WORDS], br[BASE_WORDS];
  uint64_t carry = 0;

  for (size_t i = 0; i < n; i++)
  {
    ar[i] = rev64(a[i]);
    br[i] = rev64(b[i]);
  }
  for (size_t d = 0; d + 1 < 2 * n; d++)
  {
    uint64_t l0 = 0, l1 = 0, l2 = 0, l3 = 0;
    uint64_t h0 = 0, h1 = 0, h2 = 0, h3 = 0;
    const size_t first = d < n ? 0 : d - n + 1;
    const size_t last = d < n ? d : n - 1;

    for (size_t i = first; i <= last; i++)
    {
      HOLE_PRODUCTS(l0, l1, l2, l3, a[i], b[d - i]);
      HOLE_PRODUCTS(h0, h1, h2, h3, ar[i], br[d - i]);
    }
    r[d] = carry ^ ((l0 & M0) | (l1 & M1) | (l2 & M2) | (l3 & M3));
    carry = rev64((h0 & M0) | (h1 & M1) | (h2 & M2) | (h3 & M3)) >> 1;
  }
  r[2 * n - 1] = carry;
  memset_zero(ar, sizeof ar);
  memset_zero(br, sizeof br);
}

/* The two sizes recursion reaches get their own copies with a constant n, so
 * the compiler can unroll them. The dispatch depends on the public size only.
 */
static void
base_mul(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t n)
{
  if (n == 8) base_mul_n(r, a, b, 8);
  else if (n == 7)
    base_mul_n(r, a, b, 7);
  else
    base_mul_n(r, a, b, n);
}

/* r[0 .. 2n) = a * b. tmp needs 4 * ceil(n / 2) words plus the children's. */
static void
karatsuba(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t n,
          uint64_t *tmp)
{
  if (n <= BASE_WORDS)
  {
    base_mul(r, a, b, n);
    return;
  }

  const size_t m = n >> 1, n0 = m, n1 = n - m;
  uint64_t *ta = tmp, *tb = ta + n1, *zm = tb + n1, *child = zm + 2 * n1;

  karatsuba(r, a, b, n0, child);                 /* r[0 .. 2m)  = a0 * b0 */
  karatsuba(r + 2 * m, a + m, b + m, n1, child); /* r[2m .. 2n) = a1 * b1 */
  for (size_t i = 0; i < n0; i++)
  {
    ta[i] = a[i] ^ a[m + i];
    tb[i] = b[i] ^ b[m + i];
  }
  if (n1 > n0)
  {
    ta[n0] = a[m + n0];
    tb[n0] = b[m + n0];
  }
  karatsuba(zm, ta, tb, n1, child); /* (a0 + a1)(b0 + b1) */
  for (size_t i = 0; i < 2 * n0; i++)
    zm[i] ^= r[i];
  for (size_t i = 0; i < 2 * n1; i++)
    zm[i] ^= r[2 * m + i];
  for (size_t i = 0; i < 2 * n1; i++)
    r[m + i] ^= zm[i];
}

/* Upstream's reduction mod X^PARAM_N - 1, unchanged. */
static void
reduce(uint64_t *o, const uint64_t *a)
{
  for (size_t i = 0; i < VEC_N_SIZE_64; i++)
  {
    uint64_t r = a[i + VEC_N_SIZE_64 - 1] >> (PARAM_N & 0x3F);
    uint64_t carry = a[i + VEC_N_SIZE_64] << (64 - (PARAM_N & 0x3F));
    o[i] = a[i] ^ r ^ carry;
  }
  o[VEC_N_SIZE_64 - 1] &= BITMASK(PARAM_N, 64);
}

void
vect_mul(uint64_t *o, const uint64_t *a1, const uint64_t *a2)
{
  uint64_t unreduced[2 * VEC_N_SIZE_64];
  uint64_t tmp[TMP_WORDS];

  karatsuba(unreduced, a1, a2, VEC_N_SIZE_64, tmp);
  reduce(o, unreduced);
  memset_zero(unreduced, sizeof unreduced);
  memset_zero(tmp, sizeof tmp);
}
