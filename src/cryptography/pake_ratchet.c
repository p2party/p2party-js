#include "pake_ratchet.h"

/* ---------------- CPace over Ristretto255 ---------------- */

void
cpace_ristretto255_from_hash(
    uint8_t out[crypto_core_ristretto255_BYTES],
    const uint8_t hash[crypto_core_ristretto255_HASHBYTES])
{
  crypto_core_ristretto255_from_hash(out, hash);
}

int
cpace_ristretto255_scalarmult(
    uint8_t out[crypto_core_ristretto255_BYTES],
    const uint8_t scalar[crypto_core_ristretto255_SCALARBYTES],
    const uint8_t point[crypto_core_ristretto255_BYTES])
{
  /* q = scalar * point; returns -1 if the result is the identity. */
  return crypto_scalarmult_ristretto255(out, scalar, point);
}

void
cpace_ristretto255_scalar_random(
    uint8_t out[crypto_core_ristretto255_SCALARBYTES])
{
  crypto_core_ristretto255_scalar_random(out);
}

/* ---------------- X25519 DH ratchet ---------------- */

int
x25519_keypair(uint8_t pk[crypto_scalarmult_curve25519_BYTES],
               uint8_t sk[crypto_scalarmult_curve25519_SCALARBYTES])
{
  randombytes_buf(sk, crypto_scalarmult_curve25519_SCALARBYTES);
  /* crypto_scalarmult_curve25519_base clamps sk internally. */
  return crypto_scalarmult_curve25519_base(pk, sk);
}

int
x25519_dh(uint8_t shared[crypto_scalarmult_curve25519_BYTES],
          const uint8_t sk[crypto_scalarmult_curve25519_SCALARBYTES],
          const uint8_t pk[crypto_scalarmult_curve25519_BYTES])
{
  return crypto_scalarmult_curve25519(shared, sk, pk);
}

/* ---------------- HKDF-SHA512 (RFC 5869) via libsodium ----------------
 * Thin wrappers over libsodium's native crypto_kdf_hkdf_sha512_{extract,expand}
 * (crypto_kdf_hkdf_sha512_KEYBYTES == crypto_auth_hmacsha512_BYTES == 64).
 * Export names/signatures are unchanged so src/cryptography/hkdf.ts and all
 * consumers (cpace/x3dh/ratchet) stay untouched. Both return 0 on success. */

int
hkdf_sha512_extract(uint8_t prk[crypto_auth_hmacsha512_BYTES],
                    const uint8_t *salt, const unsigned int salt_len,
                    const uint8_t *ikm, const unsigned int ikm_len)
{
  return crypto_kdf_hkdf_sha512_extract(prk, salt, (size_t)salt_len, ikm,
                                        (size_t)ikm_len);
}

int
hkdf_sha512_expand(uint8_t *out, const unsigned int out_len,
                   const uint8_t prk[crypto_auth_hmacsha512_BYTES],
                   const uint8_t *info, const unsigned int info_len)
{
  /* libsodium's expand takes ctx (= our info) then the prk LAST. */
  return crypto_kdf_hkdf_sha512_expand(out, (size_t)out_len, (const char *)info,
                                       (size_t)info_len, prk);
}

/* ---------------- Symmetric AEAD (message-key path) ---------------- */

/* out = ciphertext || Poly1305 tag (out_len == data_len + ABYTES).
 * The caller carries the fresh nonce in the v4 chunk header. */
int
encrypt_chachapoly_symmetric(
    uint8_t *out, const uint8_t *data, const unsigned int data_len,
    const uint8_t key[crypto_aead_chacha20poly1305_ietf_KEYBYTES],
    const uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES],
    const uint8_t *aad, const unsigned int aad_len)
{
  unsigned long long clen = 0;
  int res = crypto_aead_chacha20poly1305_ietf_encrypt(
      out, &clen, data, data_len, aad, aad_len, NULL, nonce, key);
  if (res != 0) return -1;
  return 0;
}

/* Inverse of encrypt_chachapoly_symmetric via libsodium's own AEAD decrypt:
 * in = ciphertext || Poly1305 tag (in_len == out_len + ABYTES), out =
 * plaintext. libsodium verifies the tag in constant time and writes NO
 * plaintext on auth failure. Returns 0 on success, -1 on authentication
 * failure. */
int
decrypt_chachapoly_symmetric(
    uint8_t *out, const uint8_t *in, const unsigned int in_len,
    const uint8_t key[crypto_aead_chacha20poly1305_ietf_KEYBYTES],
    const uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES],
    const uint8_t *aad, const unsigned int aad_len)
{
  unsigned long long mlen = 0;
  int res = crypto_aead_chacha20poly1305_ietf_decrypt(
      out, &mlen, NULL, in, in_len, aad, aad_len, nonce, key);
  if (res != 0) return -1;
  return 0;
}

/* ---------------- v4 receive path (no signature) ----------------
 * Frame:
 *   [type(1) | DH_pub(32) | N(8) | PN(8) | pqEpoch(8) | nonce(12)
 *    | ciphertext||tag]
 * Symmetric-decrypt under message_key with AAD =
 *   merkle_root || type || DH_pub || N || PN || pqEpoch.
 * The clear header excluding its random nonce is therefore authenticated
 * byte-for-byte, matching messageChunkCrypto.ts. Then verify the Merkle proof,
 * derive the leaf receipt, and return it in the decrypted buffer. */
int
receive_message_with_key(
    uint8_t decrypted[DECRYPTED_LEN], const uint8_t message[MESSAGE_LEN],
    const uint8_t merkle_root[crypto_hash_sha512_BYTES],
    const uint8_t message_key[crypto_aead_chacha20poly1305_ietf_KEYBYTES])
{
  uint8_t aad[crypto_hash_sha512_BYTES + CHUNK_AAD_HEADER_LEN];
  memcpy(aad, merkle_root, crypto_hash_sha512_BYTES);
  memcpy(aad + crypto_hash_sha512_BYTES, message, CHUNK_AAD_HEADER_LEN);

  /* Nonce = the fresh, random 12-byte per-chunk nonce carried in the CLEARTEXT
   * frame header (right after pqEpoch, before the ciphertext).
   * Receiver-derivable because it is literally on the wire, metadata-safe
   * because it is random (not an index), and birthday-safe within a
   * per-message key. NPUBBYTES == RATCHET_NONCE_LEN (both 12). */
  const uint8_t *nonce = message + CHUNK_AAD_HEADER_LEN;

  /* A named message's first cell (FRAME_TYPE_PREKEY_CHUNK, authenticated as
   * part of the AAD) carries its recipient-specific KEM capsule in place of
   * the staged plaintext's last NAMED_PREKEY_START_BYTES, which are canonical
   * zero padding. Only the shorter prefix is encrypted; the zero tail is
   * restored before the leaf is hashed, so every recipient proves the same
   * common Merkle leaf and the capsule stays outside the tree. */
  const unsigned int capsule_len
      = message[0] == FRAME_TYPE_PREKEY_CHUNK ? NAMED_PREKEY_START_BYTES : 0U;
  const unsigned int sealed_len = DECRYPTED_LEN - capsule_len;
  unsigned long long plain_len = 0;
  int d = crypto_aead_chacha20poly1305_ietf_decrypt(
      decrypted, &plain_len, NULL, message + MESSAGE_START,
      (unsigned long long)sealed_len + crypto_aead_chacha20poly1305_ietf_ABYTES,
      aad, sizeof aad, nonce, message_key);
  if (d != 0 || plain_len != sealed_len) return -2;
  if (capsule_len != 0) memset(decrypted + sealed_len, 0, capsule_len);

  /* Verify the authenticated plaintext's Merkle proof and derive its receipt.
   */
  uint32_t proofLen = ((uint32_t)decrypted[METADATA_LEN] << 24)
                      | ((uint32_t)decrypted[METADATA_LEN + 1] << 16)
                      | ((uint32_t)decrypted[METADATA_LEN + 2] << 8)
                      | (uint32_t)decrypted[METADATA_LEN + 3];
  if (proofLen % (crypto_hash_sha512_BYTES + 1) != 0 || proofLen > PROOF_LEN)
    return -3;
  size_t proofArtifactsLen = proofLen / (crypto_hash_sha512_BYTES + 1);

  uint8_t leaf[crypto_hash_sha512_BYTES];
  crypto_hash_sha512_state leaf_state;
  const uint8_t leaf_domain = 0x00;
  int h = crypto_hash_sha512_init(&leaf_state);
  if (h == 0) h = crypto_hash_sha512_update(&leaf_state, &leaf_domain, 1);
  if (h == 0)
    h = crypto_hash_sha512_update(&leaf_state,
                                  &decrypted[METADATA_LEN + PROOF_LEN],
                                  DECRYPTED_LEN - METADATA_LEN - PROOF_LEN);
  if (h == 0) h = crypto_hash_sha512_final(&leaf_state, leaf);
  if (h != 0) return -5;

  uint8_t fold[crypto_hash_sha512_BYTES];
  memcpy(fold, leaf, crypto_hash_sha512_BYTES);
  int vmp = verify_merkle_proof(proofArtifactsLen, fold, merkle_root,
                                &decrypted[METADATA_LEN + 4]);
  if (vmp != 0) return -6;

  memcpy(&decrypted[METADATA_LEN], leaf, crypto_hash_sha512_BYTES);
  return 0;
}
