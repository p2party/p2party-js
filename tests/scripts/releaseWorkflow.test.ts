import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// SEC-SDK-12: the job that holds the CDN and npm credentials runs in the
// GitHub environment `release`, so the repository owner can put required
// reviewers and the credentials themselves on that environment
// (CONTRIBUTING.md, "Public history").

interface Workflow {
  jobs: Record<string, { environment?: unknown; steps?: unknown[] }>;
}

const workflow = Bun.YAML.parse(
  readFileSync(
    fileURLToPath(
      new URL("../../.github/workflows/release.yml", import.meta.url),
    ),
    "utf-8",
  ),
) as Workflow;

describe("the tagged release workflow", () => {
  test("every job that reads a secret runs in the release environment", () => {
    const withSecrets = Object.entries(workflow.jobs).filter(([, job]) =>
      JSON.stringify(job.steps ?? []).includes("secrets."),
    );
    expect(withSecrets.map(([name]) => name)).toEqual(["tagged-release"]);
    for (const [, job] of withSecrets) expect(job.environment).toBe("release");
  });
});
