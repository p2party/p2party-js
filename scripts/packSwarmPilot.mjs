// Build unpublished research packages with the standard release layout. Each filename
// contains its digest so a package manager cannot reuse a stale archive after an edit.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { packageRoot, projectRoot, stagePackage } from "./packageStage.mjs";

const [destination, ...selected] = process.argv.slice(2);
const defaults = ["net", "rooms", "transfers"];
const owners = ["protocol", ...defaults];
if (!destination || selected.some((name) => !owners.includes(name))) {
  throw Error(
    "Usage: node scripts/packSwarmPilot.mjs <output-directory> [protocol net rooms transfers]",
  );
}
const out = resolve(destination);
mkdirSync(out, { recursive: true });
const staging = mkdtempSync(join(tmpdir(), "p2party-swarm-pack-"));
try {
  for (const name of owners.filter((name) =>
    (selected.length ? selected : defaults).includes(name),
  )) {
    const pkg = "@p2party/" + name;
    const lib = join(staging, "build", name);
    execFileSync("npm", ["run", "dist", "-w", pkg], {
      cwd: projectRoot,
      env: { ...process.env, NODE_ENV: "production", P2PARTY_OUTPUT_DIR: lib },
      stdio: "inherit",
    });
    const stage = join(staging, name);
    const { manifest } = stagePackage({
      name: pkg,
      stageRoot: stage,
      libDir: lib,
    });
    // Include the current guides for this unpublished package, including new ones.
    for (const file of [
      "README.md",
      "API.md",
      ...(name === "transfers" ? ["THIRD_PARTY_NOTICES.md"] : []),
    ]) {
      cpSync(join(packageRoot(name), file), join(stage, file));
    }
    writeFileSync(
      join(stage, "package.json"),
      JSON.stringify(
        {
          ...manifest,
          private: true,
          p2party: { ...manifest.p2party, pilot: true },
        },
        null,
        2,
      ) + "\n",
    );
    execFileSync(
      "npm",
      ["pack", "--ignore-scripts", "--silent", "--pack-destination", staging],
      { cwd: stage },
    );
    const base = "p2party-" + name + "-" + manifest.version;
    const archive = join(staging, base + ".tgz");
    const digest = createHash("sha512")
      .update(readFileSync(archive))
      .digest("hex");
    const target = join(
      out,
      base + "-" + digest.slice(0, 16) + "-swarm-pilot.tgz",
    );
    cpSync(archive, target);
    console.log(target);
  }
} finally {
  rmSync(staging, { recursive: true, force: true });
}
