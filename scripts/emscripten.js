const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const { methodsPath, libsodiumRepositoryPath } = require("./paths");

const {
  HQC_COMMIT,
  HQC_GF2X_REPLACEMENT_SHA512,
  HQC_SOURCE_TREE_SHA512,
  HQC_WRAPPER_SHA512,
  LIBSODIUM_COMMIT,
  LIBSODIUM_TREE,
  MLKEM_NATIVE_COMMIT,
  MLKEM_NATIVE_SOURCE_TREE_SHA512,
  MLKEM_WRAPPER_SHA512,
  listFiles,
  digestFiles,
} = require("./cryptoSourcePins.js");

const buildPath = path.join(process.cwd(), "src", "cryptography");
const finalJsPath = path.join(buildPath, "libcrypto.js");
const finalWasmPath = path.join(buildPath, "libcrypto.wasm");
const finalTypesPath = path.join(buildPath, "libcrypto.d.ts");
const finalProvenancePath = path.join(buildPath, "libcrypto.provenance.json");
const stagingPath = fs.mkdtempSync(
  path.join(os.tmpdir(), "p2party-libcrypto-"),
);
const stagedJsPath = path.join(stagingPath, "libcrypto.js");
const stagedWasmPath = path.join(stagingPath, "libcrypto.wasm");
const stagedTypesPath = path.join(stagingPath, "libcrypto.d.ts");
const stagedProvenancePath = path.join(
  stagingPath,
  "libcrypto.provenance.json",
);
const libsodiumSourcePath = path.join(stagingPath, "libsodium-source");
const libsodiumInstallPath = path.join(stagingPath, "libsodium-install");
const libsodiumIncludePath = path.join(libsodiumInstallPath, "include");
const libsodiumArchivePath = path.join(
  libsodiumInstallPath,
  "lib",
  "libsodium.a",
);
const hqcSourceRoot = path.join(buildPath, "vendor", "hqc");
const hqcRoot = path.join(stagingPath, "hqc-wasm32");
fs.cpSync(hqcSourceRoot, hqcRoot, { recursive: true });
// Upstream's LP64 literal shifts by 37 for HQC-5 (57637 % 64). On wasm32
// unsigned long is 32 bits. Apply a single checked portability correction to
// the staged copy; the committed upstream tree remains byte-for-byte intact.
const hqcParameters = path.join(hqcRoot, "src", "ref", "hqc-5", "parameters.h");
const upstreamParameters = fs.readFileSync(hqcParameters, "utf8");
const nativeMask = "((1UL << (a % size)) - 1)";
if (upstreamParameters.split(nativeMask).length !== 2)
  throw new Error("HQC-5 upstream BITMASK changed");
fs.writeFileSync(
  hqcParameters,
  upstreamParameters.replace(nativeMask, "((UINT64_C(1) << (a % size)) - 1)"),
);
const hqcIncludes = [
  "src/common",
  "src/common/hqc-5",
  "src/ref",
  "src/ref/hqc-5",
  "lib/fips202",
];
// src/ref/gf2x.c is replaced by hqc5_gf2x.c: the same vect_mul, computed with
// word-level constant-time carry-less products instead of a bit-serial
// schoolbook. The upstream file stays in the pinned tree, unchanged and unused.
const hqcReplacedSource = "src/ref/gf2x.c";
const hqcGf2xReplacement = "hqc5_gf2x.c";
const hqcSources = listFiles(hqcRoot)
  .filter(
    (name) =>
      name.endsWith(".c") &&
      name !== "src/common/hqc-kem.c" &&
      name !== hqcReplacedSource,
  )
  .map((name) => path.join(hqcRoot, name));
if (!fs.existsSync(path.join(hqcRoot, hqcReplacedSource)))
  throw new Error(`HQC upstream no longer contains ${hqcReplacedSource}`);
const mlkemPaths = [512, 768, 1024].map((parameterSet) =>
  path.join(buildPath, `mlkem${parameterSet}.c`),
);
const mlkemIncludePath = path.join(
  buildPath,
  "vendor",
  "mlkem-native",
  "mlkem",
);
const mlkemWrapperFiles = [512, 768, 1024]
  .flatMap((parameterSet) => [
    `mlkem${parameterSet}.c`,
    `mlkem${parameterSet}.h`,
  ])
  .sort();
const typesPath = path.join(process.cwd(), "scripts", "libcrypto.d.ts");
const types = fs.readFileSync(typesPath);
const buildMode =
  process.env.NODE_ENV === "production" ? "production" : "development";

const run = (command, args, options = {}) =>
  execFileSync(command, args, {
    cwd: options.cwd ?? process.cwd(),
    env: options.env ?? process.env,
    input: options.input,
    maxBuffer: 64 * 1024 * 1024,
    stdio: options.capture
      ? ["ignore", "pipe", "inherit"]
      : options.input
        ? ["pipe", "inherit", "inherit"]
        : "inherit",
    encoding: options.capture ? "utf8" : undefined,
  });

const capture = (command, args, options = {}) =>
  run(command, args, { ...options, capture: true }).trim();

const assertEqual = (actual, expected, description) => {
  if (actual !== expected)
    throw new Error(
      `${description} mismatch: expected ${expected}, received ${actual}`,
    );
};

const sha = (algorithm, bytes, encoding = "hex") =>
  crypto.createHash(algorithm).update(bytes).digest(encoding);

const exportedFunctions = [
  "_malloc",
  "_free",
  "_crypto_init",
  "_sign",
  "_verify",
  "_get_merkle_proof",
  "_get_merkle_root",
  "_get_merkle_root_from_proof",
  "_verify_merkle_proof",
  "_keypair_from_seed",
  "_keypair_from_secret_key",
  "_argon2",
  "_sha512_init",
  "_sha512_update",
  "_sha512_final",
  "_cpace_ristretto255_from_hash",
  "_cpace_ristretto255_scalarmult",
  "_cpace_ristretto255_scalar_random",
  "_x25519_keypair",
  "_x25519_dh",
  "_hkdf_sha512_extract",
  "_hkdf_sha512_expand",
  "_encrypt_chachapoly_symmetric",
  "_decrypt_chachapoly_symmetric",
  "_carrier_aead_xchacha20poly1305_encrypt",
  "_carrier_aead_xchacha20poly1305_decrypt",
  "_receive_message_with_key",
  "_mlkem512_keypair",
  "_mlkem512_encaps",
  "_mlkem512_decaps",
  "_hqc5_keypair",
  "_hqc5_encaps",
  "_hqc5_decaps",
  "_mlkem768_keypair",
  "_mlkem768_encaps",
  "_mlkem768_decaps",
  "_mlkem1024_keypair",
  "_mlkem1024_encaps",
  "_mlkem1024_decaps",
  "_fips202_shake256",
  "_fips202_sha3_256",
];

const emccArgs = [
  "--no-entry",
  "-fno-exceptions",
  "-fno-PIC",
  "-fPIE",
  "-fno-common",
  "-ffunction-sections",
  "-fdata-sections",
  "-fdelete-null-pointer-checks",
  "-fno-asm",
  "-ffinite-loops",
  "-fjump-tables",
  "-fno-keep-static-consts",
  "-fvectorize",
  "-s",
  "STRICT=1",
  "-s",
  "SINGLE_FILE=0",
  "-s",
  "FILESYSTEM=0",
  "-s",
  "SAFE_HEAP=1",
  "-s",
  "CHECK_NULL_WRITES=1",
  "-s",
  // The development verification artifact must also instantiate under
  // Bun/Node unit tests; the shipped production artifact stays web-only.
  buildMode === "production"
    ? "ENVIRONMENT=web,worker"
    : "ENVIRONMENT=web,worker,node",
  "-s",
  "INVOKE_RUN=0",
  "-s",
  "EXIT_RUNTIME=0",
  "-s",
  "IMPORTED_MEMORY=1",
  "-s",
  "ALLOW_MEMORY_GROWTH=1",
  "-s",
  "ABORTING_MALLOC=1",
  "-s",
  "INITIAL_MEMORY=2mb",
  "-s",
  "MAXIMUM_MEMORY=1gb",
  "-s",
  "STACK_SIZE=512kb",
  "-s",
  "GLOBAL_BASE=4096",
  "-s",
  "WASM=1",
  "-s",
  "MODULARIZE=1",
  "-s",
  'INCOMING_MODULE_JS_API=["wasmBinary","wasmMemory"]',
  "-s",
  "POLYFILL=0",
  "-s",
  "NO_DYNAMIC_EXECUTION=1",
  "-s",
  "WEBSOCKET_SUBPROTOCOL=null",
  "-s",
  "GL_EMULATE_GLES_VERSION_STRING_FORMAT=0",
  "-s",
  "GL_EXTENSIONS_IN_PREFIXED_FORMAT=0",
  "-s",
  "GL_SUPPORT_AUTOMATIC_ENABLE_EXTENSIONS=0",
  "-s",
  "GL_SUPPORT_SIMPLE_ENABLE_EXTENSIONS=0",
  "-s",
  "GL_TRACK_ERRORS=0",
  "-s",
  "GL_POOL_TEMP_BUFFERS=0",
  "-s",
  "MIN_WEBGL_VERSION=2",
  "-s",
  "MAX_WEBGL_VERSION=2",
  "-s",
  "GL_WORKAROUND_SAFARI_GETCONTEXT_BUG=0",
  "-s",
  "SUPPORT_LONGJMP=0",
  ...(buildMode === "production"
    ? ["-O3", "-s", "ASSERTIONS=0"]
    : [
        "-O0",
        "-g3",
        "--profiling",
        "-fsanitize=undefined",
        "-s",
        "ASSERTIONS=2",
        "-s",
        "SAFE_HEAP_LOG=1",
        "-s",
        "RUNTIME_DEBUG=1",
        "-s",
        "STACK_OVERFLOW_CHECK=2",
      ]),
  "-s",
  `EXPORTED_FUNCTIONS=${JSON.stringify(exportedFunctions)}`,
  "-s",
  "EXPORT_NAME=libcrypto",
  `-I${libsodiumIncludePath}`,
  `-I${mlkemIncludePath}`,
  "-o",
  stagedJsPath,
  methodsPath,
  ...mlkemPaths,
  ...hqcIncludes.map((name) => "-I" + path.join(hqcRoot, name)),
  path.join(buildPath, "hqc5.c"),
  path.join(buildPath, hqcGf2xReplacement),
  ...hqcSources,
  libsodiumArchivePath,
];

try {
  assertEqual(
    digestFiles(hqcSourceRoot, listFiles(hqcSourceRoot)),
    HQC_SOURCE_TREE_SHA512,
    "HQC v5.1.0 portable source",
  );
  assertEqual(
    digestFiles(buildPath, ["hqc5.c"]),
    HQC_WRAPPER_SHA512,
    "p2party HQC wrapper",
  );
  assertEqual(
    digestFiles(buildPath, [hqcGf2xReplacement]),
    HQC_GF2X_REPLACEMENT_SHA512,
    "p2party HQC gf2x replacement",
  );
  const mlkemSourceTreeSha512 = digestFiles(
    mlkemIncludePath,
    listFiles(mlkemIncludePath),
  );
  const mlkemWrapperSha512 = digestFiles(buildPath, mlkemWrapperFiles);
  assertEqual(
    mlkemSourceTreeSha512,
    MLKEM_NATIVE_SOURCE_TREE_SHA512,
    "mlkem-native vendored source tree SHA-512",
  );
  assertEqual(
    mlkemWrapperSha512,
    MLKEM_WRAPPER_SHA512,
    "p2party ML-KEM wrapper SHA-512",
  );

  const resolvedCommit = capture("git", [
    "-C",
    libsodiumRepositoryPath,
    "rev-parse",
    `${LIBSODIUM_COMMIT}^{commit}`,
  ]);
  const resolvedTree = capture("git", [
    "-C",
    libsodiumRepositoryPath,
    "rev-parse",
    `${LIBSODIUM_COMMIT}^{tree}`,
  ]);
  assertEqual(resolvedCommit, LIBSODIUM_COMMIT, "libsodium commit");
  assertEqual(resolvedTree, LIBSODIUM_TREE, "libsodium tree");

  fs.mkdirSync(libsodiumSourcePath);
  const sourceArchive = execFileSync(
    "git",
    [
      "-C",
      libsodiumRepositoryPath,
      "archive",
      "--format=tar",
      LIBSODIUM_COMMIT,
    ],
    { maxBuffer: 64 * 1024 * 1024 },
  );
  run("tar", ["-xf", "-", "-C", libsodiumSourcePath], {
    input: sourceArchive,
  });

  const commonHeader = fs.readFileSync(
    path.join(
      libsodiumSourcePath,
      "src",
      "libsodium",
      "include",
      "sodium",
      "private",
      "common.h",
    ),
    "utf8",
  );
  if (!commonHeader.includes("!defined(DEV_MODE) && 0"))
    throw new Error("pinned libsodium export is not a stable source tree");

  const libsodiumBuildEnv = {
    ...process.env,
    CFLAGS: "-O3",
    CPPFLAGS: "",
    LDFLAGS: "",
  };
  run(
    "emconfigure",
    [
      "./configure",
      "--disable-shared",
      "--enable-static",
      "--disable-dependency-tracking",
      "--without-pthreads",
      "--disable-ssp",
      "--disable-asm",
      "--disable-pie",
      `--prefix=${libsodiumInstallPath}`,
    ],
    { cwd: libsodiumSourcePath, env: libsodiumBuildEnv },
  );
  run("emmake", ["make", "-j4", "install"], {
    cwd: libsodiumSourcePath,
    env: libsodiumBuildEnv,
  });

  for (const configuredOutput of [
    libsodiumArchivePath,
    path.join(libsodiumIncludePath, "sodium.h"),
  ])
    if (!fs.existsSync(configuredOutput))
      throw new Error(
        `Missing configured libsodium output: ${configuredOutput}`,
      );

  fs.writeFileSync(stagedTypesPath, types);
  run("emcc", emccArgs);

  for (const generatedPath of [stagedJsPath, stagedWasmPath, stagedTypesPath])
    if (!fs.existsSync(generatedPath))
      throw new Error(`Missing generated artifact: ${generatedPath}`);

  const wasmBytes = fs.readFileSync(stagedWasmPath);

  // Record the semantic version, not emcc's banner line.
  //
  // That banner varies by how Emscripten was installed even when the compiler
  // is the same release: Homebrew builds from source and stamps "7.0.1-git",
  // while emsdk ships the tagged build and stamps "7.0.1 (<commit>)". Both
  // produce a byte-identical libcrypto.wasm. Committing the raw banner made
  // this file un-reproducible for anyone whose install method differed from
  // whoever last generated it — the release CI failed exactly this way, on a
  // cosmetic string, while the artifact it attests was identical.
  //
  // The digests below are what make the build verifiable; pinning the exact
  // release line is what makes them re-derivable. Anyone with any Emscripten
  // 7.0.1 can reproduce both the WASM and this file.
  const emscriptenBanner = capture("emcc", ["--version"]).split("\n", 1)[0];
  const emscriptenVersion = /\b(\d+\.\d+\.\d+)\b/.exec(emscriptenBanner)?.[1];
  if (!emscriptenVersion)
    throw new Error(
      `Could not parse an Emscripten version from: ${emscriptenBanner}`,
    );
  const provenance = {
    schemaVersion: 2,
    sources: {
      libsodium: {
        releaseLine: "1.0.22-stable",
        commit: LIBSODIUM_COMMIT,
        tree: LIBSODIUM_TREE,
        extraction: "git-archive",
        configuredBuild: true,
      },
      hqc: {
        version: "v5.1.0",
        parameterSet: "HQC-5",
        wasm32Patch: "BITMASK uses UINT64_C(1) to shift by 37 bits",
        commit: HQC_COMMIT,
        sourceTreeSha512: HQC_SOURCE_TREE_SHA512,
        wrapperSha512: HQC_WRAPPER_SHA512,
        replacedFiles: {
          [hqcReplacedSource]: {
            file: hqcGf2xReplacement,
            sha512: HQC_GF2X_REPLACEMENT_SHA512,
          },
        },
        backend: "portable-c",
      },
      mlkemNative: {
        release: "v2.1.0",
        commit: MLKEM_NATIVE_COMMIT,
        sourceTreeSha512: mlkemSourceTreeSha512,
        wrapperSha512: mlkemWrapperSha512,
        backend: "portable-c",
        parameterSets: [512, 768, 1024],
        multilevel: {
          shared: 768,
          noShared: [512, 1024],
        },
      },
    },
    toolchain: {
      emscripten: emscriptenVersion,
    },
    build: {
      mode: buildMode,
      linkTimeOptimization: false,
      publicSodiumApi: true,
    },
    artifact: {
      file: "libcrypto.wasm",
      bytes: wasmBytes.byteLength,
      sha512: sha("sha512", wasmBytes),
      sri: `sha512-${sha("sha512", wasmBytes, "base64")}`,
    },
  };
  fs.writeFileSync(
    stagedProvenancePath,
    `${JSON.stringify(provenance, null, 2)}\n`,
  );

  const outputs = [
    [stagedWasmPath, finalWasmPath],
    [stagedJsPath, finalJsPath],
    [stagedTypesPath, finalTypesPath],
    [stagedProvenancePath, finalProvenancePath],
  ];
  const publishSuffix = path.basename(stagingPath);
  const preparedOutputs = outputs.map(([stagedPath, finalPath], index) => {
    const preparedPath = `${finalPath}.${publishSuffix}-${index}.tmp`;
    fs.copyFileSync(stagedPath, preparedPath);
    return [preparedPath, finalPath];
  });
  const previousOutputs = outputs.map(([, finalPath]) =>
    fs.existsSync(finalPath)
      ? {
          bytes: fs.readFileSync(finalPath),
          mode: fs.statSync(finalPath).mode,
        }
      : null,
  );

  try {
    for (const [preparedPath, finalPath] of preparedOutputs)
      fs.renameSync(preparedPath, finalPath);
  } catch (error) {
    for (let i = 0; i < outputs.length; i++) {
      const [, finalPath] = outputs[i];
      const previous = previousOutputs[i];
      if (previous === null) {
        fs.rmSync(finalPath, { force: true });
      } else {
        const restorePath = `${finalPath}.${publishSuffix}-${i}.restore`;
        fs.writeFileSync(restorePath, previous.bytes, { mode: previous.mode });
        fs.renameSync(restorePath, finalPath);
      }
    }
    throw error;
  } finally {
    for (const [preparedPath] of preparedOutputs)
      fs.rmSync(preparedPath, { force: true });
  }

  console.log(
    `Successfully compiled c methods to Wasm from libsodium ${LIBSODIUM_COMMIT}.`,
  );
} finally {
  fs.rmSync(stagingPath, { recursive: true, force: true });
}
