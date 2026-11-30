#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
sodium="$root/libsodium/src/libsodium"
emcc -O3 -msimd128 --no-entry -sSTANDALONE_WASM=1 -sFILESYSTEM=0 \
  -s'EXPORTED_FUNCTIONS=["_hash_slots","_malloc","_free"]' \
  -I"$sodium/include" -I"$sodium/include/sodium" \
  "$here/hash-slots.c" "$sodium/crypto_hash/sha256/cp/hash_sha256_cp.c" \
  "$sodium/sodium/utils.c" -o "${1:?Supply an output WASM path}"
