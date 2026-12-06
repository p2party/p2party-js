import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const verifier = fileURLToPath(
  new URL("../../scripts/verifyReleaseTag.mjs", import.meta.url),
);

describe("public tag verification", () => {
  for (const [name, version, tag, passes] of [
    ["@p2party/crypto", "0.1.0", "crypto-v0.1.0", true],
    ["@p2party/rooms", "0.2.0", "rooms-v0.2.0", true],
    ["@p2party/crypto", "0.1.0", "v0.1.0", false],
    ["@p2party/crypto", "0.1.0", "session-v0.1.0", false],
    ["@p2party/crypto", "0.1.0", "crypto-v0.0.9", false],
    ["@p2party/crypto", "0.1.0-rc.0", "crypto-v0.1.0-rc.0", false],
    ["@p2party/crypto", "0.1.0-rc.0", "crypto-v0.1.0", false],
    ["@p2party/wallet", "0.1.0-testnet.1", "wallet-v0.1.0-testnet.1", false],
  ] as const) {
    test(`${tag} with ${name} ${version} ${passes ? "passes" : "fails"}`, () => {
      const cwd = mkdtempSync(join(tmpdir(), "p2party-tag-test-"));
      try {
        writeFileSync(
          join(cwd, "package.json"),
          JSON.stringify({ name, version }),
        );
        const result = spawnSync(process.execPath, [verifier], {
          cwd,
          env: { ...process.env, GITHUB_REF_NAME: tag },
        });
        expect(result.status === 0).toBe(passes);
      } finally {
        rmSync(cwd, { recursive: true, force: true });
      }
    });
  }
});
