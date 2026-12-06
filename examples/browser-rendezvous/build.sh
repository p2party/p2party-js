#!/usr/bin/env bash
# Build only the experimental browser entries. The hosting page supplies the
# matching release WASM through its existing integrity-checked loader.
#   build.sh <trial.mjs> [profiles.json]
# writes the participant module to <trial.mjs> and the one-tab trial, which
# runs both stores in the page, to localTrial.mjs beside it.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="${1:?Supply the output .mjs path}"
for entry in trial localTrial; do
  target="$out"
  [[ "$entry" == localTrial ]] && target="$(dirname "$out")/localTrial.mjs"
  bun build "examples/browser-rendezvous/$entry.ts" --conditions=p2party-source --target=browser --format=esm --minify \
    --define:process.env.NODE_ENV='"production"' --define:global=globalThis \
    --banner='const process={env:{NODE_ENV:"production"},versions:{},platform:"browser",nextTick:(callback,...args)=>queueMicrotask(()=>callback(...args))};' \
    --outfile="$target"
done
if [[ -n "${2:-}" ]]; then
  bun --conditions=p2party-source -e 'import { browserChatProfiles } from "./examples/browser-rendezvous/browserProfiles"; import { DEFAULT_BLIND_SESSION_POLICY_V1 as policy } from "@p2party/rendezvous"; const { wireVersion, authMode, pqMode } = policy; console.log(JSON.stringify({ compact: browserChatProfiles.compact, roomPolicy: { wireVersion, authMode, pqMode } }, null, 2))' > "$2"
fi
