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
  "fcea581069c50d025e16c4b72eb3edc6b13c063db9e660dceffaac281c246fe0c8ace35b0be8cdb3ebb9874f7140722d85d256d59920129e03f5492b5364fbeb";
const HQC_WRAPPER_SHA512 =
  "03dbf743812e1aca0f5057ae7927ae3c7f19673de4d8a537bfb6eb9063cb2d713a43473872f347016e68eb60652fb8d57236f51bff5eb3a1adfcefb15bf61e7c";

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

module.exports = {
  HQC_COMMIT,
  HQC_SOURCE_TREE_SHA512,
  HQC_WRAPPER_SHA512,
  LIBSODIUM_COMMIT,
  LIBSODIUM_TREE,
  MLKEM_NATIVE_COMMIT,
  MLKEM_NATIVE_SOURCE_TREE_SHA512,
  MLKEM_WRAPPER_SHA512,
  listFiles,
  digestFiles,
};
