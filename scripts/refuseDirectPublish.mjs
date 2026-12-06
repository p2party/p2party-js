#!/usr/bin/env node

console.error(
  "@p2party packages are not published to npm. Run `npm run release:pack -w @p2party/<name>`, then attach p2party-<name>-<version>.tgz and its .sha512 to the GitHub release <name>-v<version> (docs/releasing.md).",
);
process.exit(1);
