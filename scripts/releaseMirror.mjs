#!/usr/bin/env node
// A stand-in for npm and for GitHub's release downloads, on this machine, for
// a dry run of release:pack (docs/releasing.md, "A dry run"):
//
//   node scripts/releaseMirror.mjs <folder> [port]
//
// <folder> holds the dry run's tarballs under their release names, as GitHub
// serves them: <name>-v<version>/p2party-<name>-<version>.tgz and its .sha512,
// for this repository's packages and for those of another p2party repository
// (RELEASED_ELSEWHERE in releaseNames.mjs) alike. On
// http://127.0.0.1:<port>/ (55870 by default, always above 5000) it answers
// - GET /@p2party%2f<name>: the npm document of that package, one version
//   per tarball, each with the dist.integrity of its bytes;
// - GET /p2party/<repository>/releases/download/<tag>/<file>: the release
//   asset, the tarball or its .sha512, at the path of its GitHub release;
// and nothing else. Point a dry run at it with
// P2PARTY_DRY_RUN_REGISTRY=http://127.0.0.1:<port>/ and --dry-run.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";

import {
  GITHUB,
  releaseTag,
  releaseUrl,
  tarballName,
} from "./releaseNames.mjs";
import { readTarballFile } from "./releaseTarball.mjs";

/** Each release tarball of the folder (one under its release tag and name):
 * its manifest and bytes. */
export const mirroredReleases = (folder) =>
  readdirSync(folder)
    .filter((tag) => statSync(path.join(folder, tag)).isDirectory())
    .flatMap((tag) =>
      readdirSync(path.join(folder, tag))
        .filter((file) => file.endsWith(".tgz"))
        .map((file) => {
          const tarball = path.join(folder, tag, file);
          return {
            tag,
            file,
            manifest: JSON.parse(
              readTarballFile(tarball, "package/package.json").toString("utf8"),
            ),
            bytes: readFileSync(tarball),
          };
        })
        .filter(
          ({ manifest, file }) =>
            releaseTag(manifest.name, manifest.version) === tag &&
            tarballName(manifest.name, manifest.version) === file,
        ),
    );

/** The release assets a GitHub path names: <tag>/<tarball>, and .sha512. */
const RELEASE_PATH =
  /^\/p2party\/[a-z0-9-]+\/releases\/download\/(([a-z0-9-]+)-v([0-9A-Za-z.+-]+))\/(p2party-\2-\3\.tgz(?:\.sha512)?)$/u;

/** The npm document of `name`, with its tarballs served from `origin`. */
export const packument = (folder, name, origin) => {
  const versions = {};
  for (const { manifest, bytes } of mirroredReleases(folder))
    if (manifest.name === name)
      versions[manifest.version] = {
        ...manifest,
        dist: {
          tarball: releaseUrl(manifest.name, manifest.version).replace(
            GITHUB,
            origin,
          ),
          integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
        },
      };
  const list = Object.keys(versions);
  if (list.length === 0) return undefined;
  return {
    name,
    "dist-tags": { latest: list.at(-1) },
    versions,
  };
};

/** Serve `folder` on 127.0.0.1:`port`; resolves to the server once it
 * listens. */
export const serveMirror = (folder, port) => {
  if (!(port > 5000)) throw new Error(`port ${port} is not above 5000`);
  const origin = `http://127.0.0.1:${port}`;
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", origin);
    const pathname = decodeURIComponent(url.pathname);
    const send = (status, type, body) => {
      response.writeHead(status, { "content-type": type });
      response.end(body);
    };
    if (request.method !== "GET") return send(405, "text/plain", "GET only");
    const scoped = /^\/(@p2party\/[a-z0-9-]+)$/u.exec(pathname);
    if (scoped) {
      const document = packument(folder, scoped[1], origin);
      return document
        ? send(200, "application/json", JSON.stringify(document))
        : send(404, "application/json", '{"error":"Not found"}');
    }
    // Only at the path GitHub serves it from: a package's own repository.
    const release = RELEASE_PATH.exec(pathname);
    if (release) {
      const [, tag, short, version, file] = release;
      const asset = path.join(folder, tag, file);
      if (
        `${GITHUB}${pathname}`.startsWith(
          releaseUrl(`@p2party/${short}`, version),
        ) &&
        existsSync(asset)
      )
        return send(200, "application/octet-stream", readFileSync(asset));
    }
    return send(404, "text/plain", "not in this mirror");
  });
  return new Promise((resolve) =>
    server.listen(port, "127.0.0.1", () => resolve(server)),
  );
};

if (import.meta.url === `file://${process.argv[1]}`) {
  const [folder, port = "55870"] = process.argv.slice(2);
  if (!folder || !existsSync(folder))
    throw new Error("usage: node scripts/releaseMirror.mjs <folder> [port]");
  await serveMirror(path.resolve(folder), Number(port));
  console.log(
    `Dry-run registry and release downloads on http://127.0.0.1:${port}/ from ${path.resolve(folder)}`,
  );
}
