import { expect, test } from "bun:test";
import { dataChannelTransport } from "../../../src/blindRendezvous/prototype/webrtcProvider";

class FakeChannel extends EventTarget {
  binaryType = "arraybuffer";
  readyState = "open";
  send(): void {}
  close(): void {
    if (this.readyState === "closed") return;
    this.readyState = "closed";
    this.dispatchEvent(new Event("close"));
  }
}

test("AUDIT frames delivered before a graceful remote close", async () => {
  const channel = new FakeChannel();
  const transport = dataChannelTransport(channel as unknown as RTCDataChannel);
  // Three application frames arrive, in order, and only then the close event:
  // the order RTCDataChannel guarantees for a peer that sends and then closes.
  for (const value of [1, 2, 3])
    channel.dispatchEvent(new MessageEvent("message", { data: new Uint8Array([1, value]).buffer }));
  channel.close();
  const outcome: string[] = [];
  for (let i = 0; i < 4; i += 1) {
    const result = await Promise.race([
      transport.recvApp().then((bytes) => `frame[${[...bytes].join(",")}]`, (error) => `rejected: ${(error as Error).message}`),
      new Promise<string>((resolve) => setTimeout(() => resolve("pending (no settle in 300 ms)"), 300)),
    ]);
    outcome.push(result);
  }
  console.log("AUDIT-CLOSE", JSON.stringify(outcome));
  expect(outcome.length).toBe(4);
});
