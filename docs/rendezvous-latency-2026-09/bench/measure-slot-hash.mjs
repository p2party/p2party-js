import { createServer } from "node:http";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const [kernel, browserName = "chromium"] = process.argv.slice(2);
const wasm = await readFile(kernel);
const playwright = await import(
  process.env.P2PARTY_PLAYWRIGHT
    ? pathToFileURL(process.env.P2PARTY_PLAYWRIGHT).href
    : "playwright"
);
const server = createServer((req, res) => {
  if (req.url === "/kernel")
    res.writeHead(200, { "content-type": "application/wasm" }).end(wasm);
  else res.end("<!doctype html><title>Custody hash benchmark</title>");
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
let browser;
try {
  browser = await playwright[browserName].launch();
  const page = await browser.newPage();
  await page.goto("http://127.0.0.1:" + server.address().port);
  const rows = await page.evaluate(async () => {
    const { instance } = await WebAssembly.instantiateStreaming(
      fetch("/kernel"),
      {
        wasi_snapshot_preview1: {
          proc_exit() {
            throw Error("WASM exited");
          },
        },
      },
    );
    const api = instance.exports;
    api._initialize();
    const sizes = [8294, 8294, 8294, 73830, 73830];
    const chunks = sizes.map((size) =>
      Array.from({ length: 8 }, () => {
        const bytes = new Uint8Array(size);
        for (let i = 0; i < size; i += 65536)
          crypto.getRandomValues(bytes.subarray(i, i + 65536));
        return bytes;
      }),
    );
    const input = api.malloc(8 * Math.max(...sizes)),
      output = api.malloc(8 * 32);
    const heap = new Uint8Array(api.memory.buffer);
    async function native(object) {
      const copy = Uint8Array.from(object);
      try {
        return new Uint8Array(await crypto.subtle.digest("SHA-256", copy));
      } finally {
        copy.fill(0);
      }
    }
    async function scan(method) {
      const result = [];
      for (const chunk of chunks) {
        if (method === "native-serial") {
          for (const object of chunk) result.push(await native(object));
        } else if (method === "native-eight") {
          result.push(...(await Promise.all(chunk.map(native))));
        } else {
          const size = chunk[0].length;
          chunk.forEach((object, i) => heap.set(object, input + i * size));
          api.hash_slots(output, input, size, chunk.length);
          for (let i = 0; i < chunk.length; i++)
            result.push(heap.slice(output + i * 32, output + (i + 1) * 32));
        }
      }
      return result;
    }
    const methods = ["native-serial", "native-eight", "wasm-libsodium-eight"];
    const expected = await scan(methods[0]),
      records = [];
    for (let round = -3; round < 24; round++) {
      for (let offset = 0; offset < methods.length; offset++) {
        const method = methods[(round + 3 + offset) % methods.length];
        const start = performance.now(),
          hashes = await scan(method);
        const ms = performance.now() - start;
        if (!hashes.every((h, i) => h.every((b, j) => b === expected[i][j])))
          throw Error("Digest mismatch");
        if (round >= 0) records.push({ round, method, ms });
      }
    }
    api.free(output);
    api.free(input);
    return records;
  });
  for (const row of rows)
    console.log(JSON.stringify({ browser: browserName, ...row }));
} finally {
  await browser?.close();
  server.close();
}
