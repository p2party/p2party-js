// Accept the canonical PKCS#8 envelopes written by Node/OpenSSL. DER tags, lengths and
// parameterless algorithm OIDs are fixed by RFC 9881 §5 (ML) and RFC 9909 §5 (SLH).
import {
  openNativeKey,
  verifyNativeSignature,
} from "@p2party/ledger-client/crypto";
import { bytesEqual, joinBytes } from "../bytes.mjs";
/** @import { Suite } from "@p2party/ledger-client" */

/**
 * A spending key opened from a backup. `lock` wipes it, and it signs
 * nothing after.
 *
 * @typedef {object} WalletSigner
 * @property {Suite} suite
 * @property {Uint8Array} publicKey
 * @property {(digest: Uint8Array, context?: Uint8Array) => Uint8Array | Promise<Uint8Array>} sign
 * @property {() => void} lock
 */

const ML_PREFIX = Uint8Array.fromHex("020100300b0609608648016503040312");
const SLH_PREFIX = Uint8Array.fromHex("020100300b0609608648016503040316");
// Return exactly one DER value, rejecting nonminimal lengths, extra objects and truncation.
function single(input, tag) {
  if (input.length < 2 || input[0] !== tag)
    throw new Error("Invalid native key");
  let size = input[1],
    start = 2;
  if (size & 128) {
    const n = size & 127;
    if (n < 1 || n > 2 || input.length < 2 + n || input[2] === 0)
      throw new Error("Invalid native key");
    size = 0;
    for (let i = 0; i < n; i++) size = size * 256 + input[start++];
    if (size < 128) throw new Error("Invalid native key");
  }
  if (size !== input.length - start) throw new Error("Invalid native key");
  return input.subarray(start);
}
function checkedExpanded(key, expected) {
  const expanded = key.expanded();
  try {
    if (!bytesEqual(expanded, expected))
      throw new Error("Inconsistent native key");
    return key;
  } catch (error) {
    key.lock();
    throw error;
  } finally {
    expanded.fill(0);
  }
}
function mlKeys(encoded) {
  if (encoded[0] === 0x80) return openNativeKey(1, single(encoded, 0x80));
  if (encoded[0] === 0x04) return openNativeKey(1, single(encoded, 0x04), true);
  const both = single(encoded, 0x30);
  return checkedExpanded(
    openNativeKey(1, single(both.subarray(0, 34), 0x04)),
    single(both.subarray(34), 0x04),
  );
}
/**
 * Open the spending key of a backup's receive request: its PKCS#8 DER
 * (RFC 9881 for ML-DSA-65, RFC 9909 for SLH-DSA-SHA2-192s) for `suite`; an
 * Error for any other encoding or suite.
 *
 * @param {Uint8Array} der
 * @param {Suite} suite
 * @returns {WalletSigner}
 */
export function importSigner(der, suite) {
  const outer = single(der, 0x30);
  const prefix = suite === 1 ? ML_PREFIX : SLH_PREFIX;
  if (
    (suite !== 1 && suite !== 2) ||
    !bytesEqual(outer.subarray(0, prefix.length), prefix)
  )
    throw new Error("Wrong signing suite");
  const raw = single(outer.subarray(prefix.length), 0x04);
  if (suite === 1) {
    const key = mlKeys(raw);
    // Web Crypto can natively import ML-DSA on supporting runtimes. The
    // compiled provider also handles the expanded encodings in older backups.
    let live = true;
    let imported = crypto.subtle
      .importKey("pkcs8", der, "ML-DSA-65", false, ["sign"])
      .catch((error) => {
        if (error.name === "NotSupportedError" || error.name === "DataError")
          return null;
        throw error;
      });
    return {
      suite,
      publicKey: key.publicKey,
      async sign(digest, context = new Uint8Array()) {
        const native = await imported;
        if (!live) throw new Error("Wallet is locked");
        if (!native) return key.sign(digest, context);
        const signature = new Uint8Array(
          await crypto.subtle.sign(
            { name: "ML-DSA-65", context },
            native,
            digest,
          ),
        );
        if (
          !live ||
          !verifyNativeSignature(
            suite,
            signature,
            digest,
            key.publicKey,
            context,
          )
        )
          throw new Error("Native signature self-check failed");
        return signature;
      },
      lock() {
        live = false;
        imported = null;
        key.lock();
      },
    };
  }
  if (raw.length !== 96) throw new Error("Invalid SLH key length");
  return checkedExpanded(openNativeKey(2, raw.subarray(0, 72)), raw);
}

// Preserve the original RFC 9881 seed-only and RFC 9909 expanded PKCS#8 backups.
/**
 * A new receiving key of `suite` (1, ML-DSA-65, or 2, SLH-DSA-SHA2-192s):
 * its PKCS#8 DER, which the caller wipes, and its public key.
 *
 * @param {Suite} suite
 * @returns {Promise<{ der: Uint8Array, publicKey: Uint8Array }>}
 */
export async function generateNativeReceive(suite) {
  if (suite !== 1 && suite !== 2) throw new Error("Unsupported signing suite");
  if (suite === 1) {
    let pair;
    try {
      pair = await crypto.subtle.generateKey("ML-DSA-65", true, [
        "sign",
        "verify",
      ]);
    } catch (error) {
      if (error.name !== "NotSupportedError") throw error;
    }
    if (pair) {
      const der = new Uint8Array(
        await crypto.subtle.exportKey("pkcs8", pair.privateKey),
      );
      try {
        return {
          der,
          publicKey: new Uint8Array(
            await crypto.subtle.exportKey("raw-public", pair.publicKey),
          ),
        };
      } catch (error) {
        der.fill(0);
        throw error;
      }
    }
  }
  const seed = crypto.getRandomValues(new Uint8Array(suite === 1 ? 32 : 72));
  let key, expanded;
  try {
    key = openNativeKey(suite, seed);
    const der =
      suite === 1
        ? joinBytes(
            Uint8Array.fromHex("3034"),
            ML_PREFIX,
            Uint8Array.fromHex("04228020"),
            seed,
          )
        : joinBytes(
            Uint8Array.fromHex("3072"),
            SLH_PREFIX,
            Uint8Array.fromHex("0460"),
            (expanded = key.expanded()),
          );
    return { der, publicKey: key.publicKey };
  } finally {
    seed.fill(0);
    expanded?.fill(0);
    key?.lock();
  }
}
