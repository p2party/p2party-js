import { expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import { workerSource } from "../src/roomFrameCrypto";

type Frame = { data: ArrayBuffer };
interface WorkerScope {
  onmessage(event: { data: { direction: string; key: CryptoKey } }): void;
  onrtctransform(event: {
    transformer: {
      options: { direction: string };
      readable: ReadableStream<Frame>;
      writable: WritableStream<Frame>;
    };
  }): void;
}
async function frames(direction: string, key: CryptoKey, input: Frame[]) {
  const scope = {} as WorkerScope;
  runInNewContext(workerSource, { self: scope, crypto, TransformStream });
  scope.onmessage({ data: { direction, key } });
  const output: Frame[] = [];
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  scope.onrtctransform({
    transformer: {
      options: { direction },
      readable: new ReadableStream<Frame>({
        start(controller) {
          for (const f of input) controller.enqueue({ data: f.data.slice(0) });
          controller.close();
        },
      }),
      writable: new WritableStream<Frame>({
        write(frame) {
          output.push(frame);
        },
        close: resolve,
        abort: reject,
      }),
    },
  });
  await promise;
  return output;
}
test("encoded frame encryption accepts reordered authentic frames, drops damaged packets and duplicates", async () => {
  const keys = await Promise.all(
    [0, 1].map(() =>
      crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]),
    ),
  );
  const plain = [1, 2, 3, 4].map((n) => ({ data: Uint8Array.of(n).buffer }));
  const wire = await frames("send", keys[0], plain);
  expect(wire.every((f) => f.data.byteLength === 21)).toBe(true);
  const damaged = wire[1].data.slice(0);
  new Uint8Array(damaged)[7] ^= 1;
  const opened = await frames("receive", keys[0], [
    wire[2],
    { data: damaged },
    wire[0],
    wire[2],
    wire[1],
    wire[3],
  ]);
  expect(opened.map((f) => new Uint8Array(f.data)[0])).toEqual([3, 1, 2, 4]);
  expect(await frames("receive", keys[1], wire)).toEqual([]);
});
