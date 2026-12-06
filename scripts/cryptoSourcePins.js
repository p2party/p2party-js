const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const LIBSODIUM_COMMIT = "05de1ce8088d4281a6264800070baf4ddf17b6a4";
const LIBSODIUM_TREE = "08eb21829cd70a2bf53acae3f88f435eef0cfd5f";
const MLKEM_NATIVE_COMMIT = "4d69d6b0358e678e3a694ea1bb8404a41770f68e";
const MLKEM_NATIVE_SOURCE_TREE_SHA512 =
  "df70593dba385182236c4a60bf9a4f27faf32bb1906f777e1f59d8c2e49aefea038fc428b2d4df4fac22ff1cb9d54a44f44a3c057c23823517d360f2efe034cd";
const MLKEM_WRAPPER_SHA512 =
  "4a94c0bc1d6e4b9dd3967bba66b39e2e7048ddc6add17cf7b1df27252563ba3824d91ad909d098ee40cf98b279ef2930af133ef0909ea0ec4195145e970c46a0";

const HQC_COMMIT = "06567ccbad10580d78dd7863b15d23f41076d57f";
const HQC_SOURCE_TREE_SHA512 =
  "18f6edef103ec65a24ddefdc19bdab66d130c5e3938894d5ade173adc780b0fb496a68a1269669ae36c4f0f3cdec367c3f90a5a03756d7f051ce99bdccf1f2fd";
const HQC_WRAPPER_SHA512 =
  "01c40d9020eb122c531c8c639611ad098c97baf7a35966a0f0aae6d04a78110df86c27d921f2a33ca9cff69ed81a6a7e8c5f36395c861352090ba5fcbd2c8da2";
// src/crypto/hqc5_gf2x.c, compiled in place of upstream src/ref/gf2x.c.
const HQC_GF2X_REPLACEMENT_SHA512 =
  "b0ca17823cbf34df36fa8bf38980f5feec98c3613645d59b2bff47c7ea096537be24313bb4948f87978f0c9e3e0b188c6f30e6038d74b40f03e1f0e4edad9048";
// src/crypto/wordlist.json, the BIP39 English wordlist (plain SHA-512).
const ENGLISH_WORDLIST_SHA512 =
  "c0143ee33fc59956e5de5049a1c95e953d4b1d57ce963c51dc6ed0f1f998cb3350ff21243f90e6ecc3ec8eab89d2281cd9e508eb471950b17a66510c5c67b4eb";
const MLKEM_WRAPPER_FILES = [512, 768, 1024]
  .flatMap((parameterSet) => [
    `mlkem${parameterSet}.c`,
    `mlkem${parameterSet}.h`,
  ])
  .sort();

const listFiles = (root, current = root) =>
  fs
    .readdirSync(current, { withFileTypes: true })
    .flatMap((entry) => {
      const absolutePath = path.join(current, entry.name);
      return entry.isDirectory()
        ? listFiles(root, absolutePath)
        : [path.relative(root, absolutePath).split(path.sep).join("/")];
    })
    .sort();

const digestFiles = (root, relativePaths) => {
  const hash = crypto.createHash("sha512");
  for (const relativePath of relativePaths) {
    const bytes = fs.readFileSync(path.join(root, relativePath));
    const byteLength = Buffer.alloc(8);
    byteLength.writeBigUInt64BE(BigInt(bytes.byteLength));
    hash.update(relativePath);
    hash.update(Buffer.from([0]));
    hash.update(byteLength);
    hash.update(bytes);
  }
  return hash.digest("hex");
};

/**
 * Every pinned source of the WASM build under `root` (the repository), each
 * as `{ description, actual, expected }`. A file that cannot be read has the
 * error as `actual`. The libsodium pins resolve the pinned commit in the
 * `libsodium` checkout; pass `{ libsodium: false }` where there is none.
 */
const sourcePinChecks = (root, { libsodium = true } = {}) => {
  const cryptoRoot = path.join(root, "src", "crypto");
  const hqcRoot = path.join(cryptoRoot, "vendor", "hqc");
  const mlkemRoot = path.join(cryptoRoot, "vendor", "mlkem-native", "mlkem");
  const git = (revision) =>
    execFileSync(
      "git",
      ["-C", path.join(root, "libsodium"), "rev-parse", revision],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      },
    ).trim();
  const pins = [
    [
      "HQC v5.1.0 portable source",
      () => digestFiles(hqcRoot, listFiles(hqcRoot)),
      HQC_SOURCE_TREE_SHA512,
    ],
    [
      "p2party HQC wrapper",
      () => digestFiles(cryptoRoot, ["hqc5.c"]),
      HQC_WRAPPER_SHA512,
    ],
    [
      "p2party HQC gf2x replacement",
      () => digestFiles(cryptoRoot, ["hqc5_gf2x.c"]),
      HQC_GF2X_REPLACEMENT_SHA512,
    ],
    [
      "mlkem-native vendored source tree SHA-512",
      () => digestFiles(mlkemRoot, listFiles(mlkemRoot)),
      MLKEM_NATIVE_SOURCE_TREE_SHA512,
    ],
    [
      "p2party ML-KEM wrapper SHA-512",
      () => digestFiles(cryptoRoot, MLKEM_WRAPPER_FILES),
      MLKEM_WRAPPER_SHA512,
    ],
    [
      "BIP39 English wordlist",
      () =>
        crypto
          .createHash("sha512")
          .update(fs.readFileSync(path.join(cryptoRoot, "wordlist.json")))
          .digest("hex"),
      ENGLISH_WORDLIST_SHA512,
    ],
    ...(libsodium
      ? [
          [
            "libsodium commit",
            () => git(`${LIBSODIUM_COMMIT}^{commit}`),
            LIBSODIUM_COMMIT,
          ],
          [
            "libsodium tree",
            () => git(`${LIBSODIUM_COMMIT}^{tree}`),
            LIBSODIUM_TREE,
          ],
        ]
      : []),
  ];
  return pins.map(([description, digest, expected]) => {
    let actual;
    try {
      actual = digest();
    } catch (error) {
      actual = String(error?.message ?? error);
    }
    return { description, actual, expected };
  });
};

/** Throw on the first pinned source that differs from its pin. */
const assertSourcePins = (root, options) => {
  for (const { description, actual, expected } of sourcePinChecks(
    root,
    options,
  ))
    if (actual !== expected)
      throw new Error(
        `${description} mismatch: expected ${expected}, received ${actual}`,
      );
};

module.exports = {
  ENGLISH_WORDLIST_SHA512,
  HQC_COMMIT,
  HQC_GF2X_REPLACEMENT_SHA512,
  HQC_SOURCE_TREE_SHA512,
  HQC_WRAPPER_SHA512,
  LIBSODIUM_COMMIT,
  LIBSODIUM_TREE,
  MLKEM_NATIVE_COMMIT,
  MLKEM_NATIVE_SOURCE_TREE_SHA512,
  MLKEM_WRAPPER_FILES,
  MLKEM_WRAPPER_SHA512,
  assertSourcePins,
  listFiles,
  digestFiles,
  sourcePinChecks,
};
