// @p2party/wallet: its version. Each part of the wallet is an entry of its
// own (README.md), so a page loads only the parts it uses.
import manifest from "../package.json" with { type: "json" };

/** This package's version, as its package.json gives it. */
export const VERSION = manifest.version;
