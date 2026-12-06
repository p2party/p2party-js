#!/usr/bin/env node
// Check that the CDN serves one @p2party package's release byte for byte:
// every runtime file of lib/ in its release tarball, under
// cdn.p2party.com/<package>@<version>/ (P2PARTY_CDN_BASE_URL names another
// origin). For @p2party/crypto the WASM must also match its provenance.
//
//   npm run verify:cdn -w @p2party/<name>
import { createHash } from "node:crypto";

import { readReleaseTarball } from "./releaseTarball.mjs";

const { manifest, directory, assets } = readReleaseTarball();

const wasm = assets.find(({ file }) => file === "libcrypto.wasm");
if (wasm) {
  const provenance = JSON.parse(
    assets
      .find(({ file }) => file === "libcrypto.provenance.json")
      ?.bytes.toString("utf8") ?? "{}",
  );
  const digest = createHash("sha512").update(wasm.bytes).digest();
  if (provenance.artifact?.sha512 !== digest.toString("hex"))
    throw new Error("the packaged WASM does not match its provenance SHA-512");
  if (provenance.artifact?.sri !== `sha512-${digest.toString("base64")}`)
    throw new Error("the packaged WASM does not match its provenance SRI");
}

const baseUrl =
  process.env.P2PARTY_CDN_BASE_URL?.trim() || "https://cdn.p2party.com/";
const attempts = 8;

const verify = async ({ key, bytes }) => {
  const url = new URL(key, baseUrl);
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      const response = await fetch(url, {
        cache: "no-store",
        headers: { "cache-control": "no-cache" },
      });
      if (!response.ok)
        throw new Error(`the CDN answered HTTP ${String(response.status)}`);
      // fetch decodes the gzip the CDN stores: these are the bytes a page runs.
      const received = Buffer.from(await response.arrayBuffer());
      if (!received.equals(bytes))
        throw new Error("the CDN serves bytes that differ from the release");
      return url;
    } catch (error) {
      lastError = error;
      if (attempt === attempts) break;
      const delayMs = Math.min(1_000 * 2 ** (attempt - 1), 8_000);
      console.warn(
        `${url.href}: attempt ${String(attempt)}/${String(attempts)} failed: ${error.message}; retrying in ${String(delayMs)} ms`,
      );
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  throw new Error(
    `CDN verification failed for ${url.href}: ${lastError?.message ?? "unknown error"}`,
  );
};

for (const asset of assets) {
  const url = await verify(asset);
  console.log(
    `Verified ${url.href}: ${asset.bytes.byteLength} bytes, SHA-512 ${createHash("sha512").update(asset.bytes).digest("hex")}`,
  );
}
console.log(
  `The CDN serves ${manifest.name} ${manifest.version} under ${directory}/ byte for byte`,
);
