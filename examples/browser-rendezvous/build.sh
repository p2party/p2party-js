#!/usr/bin/env bash
# Build only the experimental browser entry. The hosting page supplies the
# matching release WASM through its existing integrity-checked loader.
set -euo pipefail
cd "$(dirname "$0")/../.."
bun build examples/browser-rendezvous/trial.ts --target=browser --format=esm --minify \
  --define:process.env.NODE_ENV='"production"' --define:global=globalThis \
  --banner='const process={env:{NODE_ENV:"production"},versions:{},platform:"browser",nextTick:(callback,...args)=>queueMicrotask(()=>callback(...args))};' \
  --outfile="${1:?Supply the output .mjs path}"
if [[ -n "${2:-}" ]]; then
  bun -e 'import { browserChatProfiles } from "./examples/browser-rendezvous/browserProfiles"; import { DEFAULT_BLIND_SESSION_POLICY_V1 as policy } from "./src/blindRendezvous/roomPolicyV4"; const { wireVersion, authMode, pqMode } = policy; console.log(JSON.stringify({ compact: browserChatProfiles.compact, roomPolicy: { wireVersion, authMode, pqMode } }, null, 2))' > "$2"
fi
