import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const uploaderUrl = new URL("../../scripts/uploadToCDN.mjs", import.meta.url)
  .href;

interface UploadResult {
  error?: string;
  puts: {
    key: string;
    contentType: string;
    contentEncoding?: string;
    decodedMatches: boolean;
    storedHashMatches: boolean;
    ifNoneMatch: string;
  }[];
  wasmGets: number;
  raced: boolean;
}

/**
 * Run the real CLI with an isolated S3 mock and temporary synthetic assets.
 * A child keeps the mock out of other SDK tests; it never creates a real client
 * or reads deployment credentials or built release assets.
 */
const runUploader = (existing: "absent" | "raw" | "different" | "race") => {
  const result = spawnSync(
    process.execPath,
    [
      "--no-env-file",
      "--eval",
      `
      import { mock } from "bun:test";
      import { createHash } from "node:crypto";
      import { gunzipSync } from "node:zlib";
      import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
      import { tmpdir } from "node:os";
      import { join } from "node:path";

      import { execFileSync } from "node:child_process";

      const existing = ${JSON.stringify(existing)};
      const raw = {
        "crypto.mjs": Buffer.from("export const crypto = {};"),
        "message-kem.worker.js": Buffer.from("self.onmessage = () => {};"),
        "libcrypto.wasm": Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
      };
      const hash = (body) => createHash("sha512").update(body).digest("hex");
      const puts = [];
      let wasmGets = 0;
      let raced = false;
      const remote = existing === "different"
        ? Buffer.concat([raw["libcrypto.wasm"], Buffer.from([1])])
        : raw["libcrypto.wasm"];
      const notFound = () => Object.assign(new Error("fixture missing"), { name: "NotFound" });

      class Command { constructor(input) { this.input = input; } }
      class HeadObjectCommand extends Command {}
      class GetObjectCommand extends Command {}
      class PutObjectCommand extends Command {}
      class S3Client {
        async send(command) {
          const input = command.input;
          const name = input.Key.split("/").at(-1);
          const wasm = name === "libcrypto.wasm";
          if (command instanceof HeadObjectCommand) {
            if (!wasm || existing === "absent" || (existing === "race" && !raced)) throw notFound();
            const metadata = existing === "raw" ? {} : { sha512: hash(remote) };
            return { Metadata: metadata, ContentType: "application/wasm" };
          }
          if (command instanceof GetObjectCommand) {
            if (!wasm) throw new Error("unexpected fixture GET");
            wasmGets++;
            return { Body: { transformToByteArray: async () => remote } };
          }
          if (!(command instanceof PutObjectCommand)) throw new Error("unexpected command");
          puts.push({
            key: input.Key,
            contentType: input.ContentType,
            contentEncoding: input.ContentEncoding,
            decodedMatches: gunzipSync(input.Body).equals(raw[name]),
            storedHashMatches: input.Metadata.sha512 === hash(input.Body),
            ifNoneMatch: input.IfNoneMatch,
          });
          if (wasm && existing === "race") {
            raced = true;
            throw Object.assign(new Error("fixture raced"), { $metadata: { httpStatusCode: 412 } });
          }
          return {};
        }
      }
      mock.module("@aws-sdk/client-s3", () => ({ S3Client, HeadObjectCommand, GetObjectCommand, PutObjectCommand }));
      const previousDirectory = process.cwd();
      const fixture = mkdtempSync(join(tmpdir(), "p2party-cdn-test-"));
      // A release tarball as release:pack writes it, with a declaration the
      // CDN does not serve.
      mkdirSync(join(fixture, "package", "lib"), { recursive: true });
      writeFileSync(
        join(fixture, "package", "package.json"),
        JSON.stringify({ name: "@p2party/crypto", version: "0.1.0" }),
      );
      for (const [name, bytes] of Object.entries(raw))
        writeFileSync(join(fixture, "package", "lib", name), bytes);
      writeFileSync(join(fixture, "package", "lib", "crypto.d.ts"), "export {};");
      const tarball = join(fixture, "p2party-crypto-0.1.0.tgz");
      execFileSync("tar", ["-czf", tarball, "-C", fixture, "package"]);
      writeFileSync(
        tarball + ".sha512",
        hash(readFileSync(tarball)) + "  p2party-crypto-0.1.0.tgz\\n",
      );
      process.env.P2PARTY_RELEASE_TARBALL = tarball;
      process.chdir(fixture);
      let error;
      try { await import(${JSON.stringify(uploaderUrl)}); }
      catch (cause) { error = cause.message; }
      finally { process.chdir(previousDirectory); rmSync(fixture, { recursive: true, force: true }); }
      console.log("CDN_TEST_RESULT=" + JSON.stringify({ error, puts, wasmGets, raced }));
      `,
    ],
    {
      cwd: repoRoot,
      encoding: "utf8",
      env: {
        PATH: process.env.PATH,
        AWS_S3_BUCKET: "offline-test-bucket",
        AWS_S3_REGION: "offline-test-region",
        AWS_S3_ENDPOINT: "",
        AWS_S3_ACCESS_KEY: "",
        AWS_S3_SECRET_KEY: "",
        AWS_S3_FORCE_PATH_STYLE: "",
      },
    },
  );
  if (result.status !== 0)
    throw new Error(`Offline uploader fixture failed: ${result.stderr}`);
  const line = result.stdout
    .split("\n")
    .find((value) => value.startsWith("CDN_TEST_RESULT="));
  if (!line) throw new Error("Offline uploader fixture produced no result");
  return JSON.parse(line.slice("CDN_TEST_RESULT=".length)) as UploadResult;
};

describe("immutable CDN gzip delivery", () => {
  test("uploads each runtime file of the release tarball, gzipped, under <package>@<version>/", () => {
    const result = runUploader("absent");
    expect(result.error).toBeUndefined();
    expect(result.puts.map(({ key }) => key).sort()).toEqual([
      "crypto@0.1.0/crypto.mjs",
      "crypto@0.1.0/libcrypto.wasm",
      "crypto@0.1.0/message-kem.worker.js",
    ]);
    for (const asset of result.puts) {
      expect(asset.contentEncoding).toBe("gzip");
      expect(asset.decodedMatches).toBe(true);
      expect(asset.storedHashMatches).toBe(true);
      expect(asset.ifNoneMatch).toBe("*");
    }
    expect(
      result.puts.find((asset) => asset.key.endsWith("/libcrypto.wasm"))
        ?.contentType,
    ).toBe("application/wasm");
  });

  test("keeps an already published raw WASM object without replacing its representation", () => {
    const result = runUploader("raw");
    expect(result.error).toBeUndefined();
    expect(result.wasmGets).toBe(1);
    expect(
      result.puts.some((asset) => asset.key.endsWith("/libcrypto.wasm")),
    ).toBe(false);
  });

  test("refuses different decoded WASM under the same versioned key", () => {
    const result = runUploader("different");
    expect(result.error).toContain("refusing to replace immutable CDN object");
    expect(
      result.puts.some((asset) => asset.key.endsWith("/libcrypto.wasm")),
    ).toBe(false);
  });

  test("a concurrent raw upload wins without a compressed overwrite", () => {
    const result = runUploader("race");
    expect(result.error).toBeUndefined();
    expect(result.raced).toBe(true);
    expect(result.wasmGets).toBe(1);
    expect(
      result.puts.filter((asset) => asset.key.endsWith("/libcrypto.wasm")),
    ).toHaveLength(1);
  });
});
