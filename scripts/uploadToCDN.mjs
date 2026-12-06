// Upload one @p2party package's release to the CDN, under
// cdn.p2party.com/<package>@<version>/: every runtime file of lib/ in its
// release tarball (scripts/releaseTarball.mjs), gzipped, immutable.
//
//   npm run uploadcdn -w @p2party/<name>
import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";

import {
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { readReleaseTarball } from "./releaseTarball.mjs";

const sha512Hex = (bytes) => createHash("sha512").update(bytes).digest("hex");

const requiredEnvironment = (name) => {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
};

const bucket = requiredEnvironment("AWS_S3_BUCKET");
const region = requiredEnvironment("AWS_S3_REGION");
const endpoint = process.env.AWS_S3_ENDPOINT?.trim();
const accessKeyId = process.env.AWS_S3_ACCESS_KEY?.trim();
const secretAccessKey = process.env.AWS_S3_SECRET_KEY?.trim();
if (Boolean(accessKeyId) !== Boolean(secretAccessKey))
  throw new Error(
    "AWS_S3_ACCESS_KEY and AWS_S3_SECRET_KEY must either both be set or both be omitted",
  );

// An unset GitHub Actions secret renders as an empty string, not as an absent
// variable, so `env: FOO: ${{ secrets.FOO }}` sets FOO="" when FOO is not
// configured. Treating "" as a bad value made an *optional* setting fail the
// release with "must be true or false", which reads like a typo rather than a
// missing secret. Empty means unset here, the same as omitted.
const forcePathStyleValue =
  process.env.AWS_S3_FORCE_PATH_STYLE?.trim() || undefined;
if (
  forcePathStyleValue !== undefined &&
  forcePathStyleValue !== "true" &&
  forcePathStyleValue !== "false"
)
  throw new Error(
    `AWS_S3_FORCE_PATH_STYLE must be "true" or "false"; got "${forcePathStyleValue}"`,
  );

const client = new S3Client({
  region,
  ...(endpoint ? { endpoint } : {}),
  forcePathStyle: forcePathStyleValue === "true",
  ...(accessKeyId && secretAccessKey
    ? { credentials: { accessKeyId, secretAccessKey } }
    : {}),
});

const { manifest, assets } = readReleaseTarball();

const isNotFound = (error) =>
  error?.name === "NotFound" ||
  error?.name === "NoSuchKey" ||
  error?.$metadata?.httpStatusCode === 404;

const headObject = async (key) => {
  try {
    return await client.send(
      new HeadObjectCommand({
        Bucket: bucket,
        Key: key,
      }),
    );
  } catch (error) {
    if (isNotFound(error)) return undefined;
    throw error;
  }
};

/**
 * Confirm a republish carries the same artifact, comparing what the browser
 * would actually execute rather than the bytes we happen to have stored.
 *
 * Current assets use deterministic gzip. Older objects can be raw WASM or
 * gzip with a different MTIME header, so identical decoded content need not
 * have identical stored bytes. Keep that existing representation untouched;
 * this comparison permits a safe rerun, never an overwrite of a versioned key.
 *
 * Fetching and decoding the object costs one GET per asset and answers the
 * question that matters: is the published artifact the one this build made?
 */
const assertSameObject = async (key, head, compressedSha512, raw) => {
  if (head?.Metadata?.sha512 === compressedSha512) return "identical bytes";

  const published = await client.send(
    new GetObjectCommand({ Bucket: bucket, Key: key }),
  );
  // The SDK hands back the stored bytes without applying Content-Encoding, so
  // a gzip object arrives compressed. Detect it by magic number rather than by
  // trusting the header or the SDK's behaviour, and compare what a browser
  // would actually run.
  const decoded = (bytes) =>
    bytes.length > 1 && bytes[0] === 0x1f && bytes[1] === 0x8b
      ? gunzipSync(bytes)
      : bytes;

  const publishedBytes = decoded(
    Buffer.from(await published.Body.transformToByteArray()),
  );
  const localBytes = decoded(raw);

  if (!publishedBytes.equals(localBytes))
    throw new Error(
      `refusing to replace immutable CDN object ${key}: published content is ` +
        `${sha512Hex(publishedBytes)}, this release builds ${sha512Hex(localBytes)}`,
    );
  return "identical content, different compression";
};

for (const asset of assets) {
  // Level 9 with no name or time in the header: the same bytes each run.
  const body = gzipSync(asset.bytes, { level: 9 });
  const sha512 = createHash("sha512").update(body).digest("hex");
  const { key } = asset;
  const existing = await headObject(key);
  if (existing) {
    const how = await assertSameObject(key, existing, sha512, asset.bytes);
    console.log(`Already published ${key} (${how})`);
    continue;
  }

  try {
    await client.send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: body,
        CacheControl: "public, max-age=31536000, immutable",
        ContentType: asset.contentType,
        ContentEncoding: "gzip",
        Metadata: { sha512 },
        IfNoneMatch: "*",
      }),
    );
    console.log(`Published lib/${asset.file} -> ${key} (${sha512})`);
  } catch (error) {
    if (error?.$metadata?.httpStatusCode !== 412) throw error;
    const racedObject = await headObject(key);
    if (!racedObject) throw error;
    const how = await assertSameObject(key, racedObject, sha512, asset.bytes);
    console.log(`Already published concurrently ${key} (${how})`);
  }
}

console.log(
  `Published immutable CDN assets for ${manifest.name} ${manifest.version}`,
);
