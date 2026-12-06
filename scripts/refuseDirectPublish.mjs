#!/usr/bin/env node
// Each package's prepublishOnly: a package is never published from its
// folder. `npm publish <tarball>` runs no script, so the owner's publish of a
// first version from its GitHub release passes.

console.error(
  "@p2party packages are not published from the repository. A release goes through the tag workflow in docs/releasing.md: the owner pushes the tag <name>-v<version>, and CI builds the tarball, creates the GitHub release and stages that tarball on npm. A package's first version is published by hand from the GitHub release's tarball: npm publish ./p2party-<name>-<version>.tgz (docs/releasing.md, \"The first version of a package\").",
);
process.exit(1);
