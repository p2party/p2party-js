// The tag a release workflow runs for must name the package in the current
// folder and its version: <package>-v<version>, such as crypto-v0.1.0.
import { readFileSync } from "node:fs";

const { name, version } = JSON.parse(readFileSync("package.json", "utf8"));
const tag = process.env.GITHUB_REF_NAME;
const expected = `${String(name).replace(/^@p2party\//u, "")}-v${version}`;

// The workflow publishes immutable CDN assets and a GitHub release; a
// candidate version is packed and checked locally with release:pack.
if (!/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/u.test(version))
  throw new Error(
    `The release workflow requires a stable package version, received ${version}`,
  );
if (tag !== expected)
  throw new Error(
    `Tag ${String(tag)} does not name ${name} ${version}; expected ${expected}`,
  );
