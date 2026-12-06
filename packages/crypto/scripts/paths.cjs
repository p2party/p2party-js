const path = require("path");

/** The @p2party/crypto package: its sources and the libsodium checkout. */
const packageRoot = path.resolve(__dirname, "..");
const srcPath = path.join(packageRoot, "src");
const methodsPath = path.join(srcPath, "libcrypto.c");
const libsodiumRepositoryPath = path.join(packageRoot, "libsodium");

module.exports = {
  packageRoot,
  srcPath,
  methodsPath,
  libsodiumRepositoryPath,
};
