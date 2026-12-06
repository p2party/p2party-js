import { cpus } from "node:os";
import {
  serializeMetadata,
  deserializeMetadata,
} from "../packages/protocol/src/metadata";
import {
  hexToUint8Array,
  uint8ArrayToHex,
} from "../packages/crypto/src/uint8array";

let checksum = 0;
function measure(name: string, iterations: number, operation: () => number) {
  const samples: number[] = [];
  for (let batch = 0; batch < 10; batch++) {
    const start = performance.now();
    for (let i = 0; i < iterations; i++) checksum ^= operation();
    if (batch > 0)
      samples.push(((performance.now() - start) * 1000) / iterations);
  }
  samples.sort((a, b) => a - b);
  console.log(
    JSON.stringify({ name, medianMicroseconds: samples[4], iterations }),
  );
}

console.log(
  JSON.stringify({ bun: Bun.version, cpu: cpus()[0]?.model, samples: 9 }),
);
for (const length of [64, 16384]) {
  const bytes = Uint8Array.from({ length }, (_, i) => i);
  const hex = uint8ArrayToHex(bytes);
  const iterations = length === 64 ? 100000 : 1000;
  measure("hex encode " + length, iterations, () =>
    uint8ArrayToHex(bytes).charCodeAt(length),
  );
  measure(
    "hex decode " + length,
    iterations,
    () => hexToUint8Array(hex)[length - 1],
  );
}
const metadata = {
  schemaVersion: 1,
  messageType: 1,
  hash: new Uint8Array(64),
  totalSize: 16384,
  date: new Date(1000),
  name: "example-file.pdf",
  chunkStartIndex: 0,
  chunkEndIndex: 1,
  chunkIndex: 0,
};
const wire = serializeMetadata(metadata);
measure("file metadata encode", 20000, () => serializeMetadata(metadata)[8]);
measure(
  "file metadata decode",
  20000,
  () => deserializeMetadata(wire).name.length,
);
console.log(JSON.stringify({ checksum }));
