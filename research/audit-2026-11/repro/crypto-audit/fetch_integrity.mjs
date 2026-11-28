import http from "node:http";
const server = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/wasm", "access-control-allow-origin": "*" });
  res.end(Buffer.from("this is not the pinned wasm"));
});
await new Promise((r) => server.listen(58231, "127.0.0.1", r));
const integrity = "sha384-K0QqktkF2/8IHMDEgDIcyDl/ywcUXUO8fF1ZzcwhVrUYfGn8jN8Foohn1+bw4HmZ";
const runtime = typeof Bun !== "undefined" ? `bun ${Bun.version}` : `node ${process.version}`;
try {
  const resp = await fetch("http://127.0.0.1:58231/libcrypto.wasm", { integrity });
  const buf = await resp.arrayBuffer();
  console.log(runtime, "-> fetch with WRONG-CONTENT integrity RESOLVED, ok =", resp.ok, "bytes =", buf.byteLength, "(integrity NOT enforced)");
} catch (e) {
  console.log(runtime, "-> fetch rejected:", e?.cause?.message ?? e.message, "(integrity enforced)");
}
server.close();
