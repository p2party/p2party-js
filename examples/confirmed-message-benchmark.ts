/** Local browser fixture. Place its JS bundle beside this SDK's libcrypto.wasm.
 * Records computation and bytes on an in-memory pair, excluding socket RTT. */
import { messageKemWorkerBytes } from "../src/cryptography/messageKemWorkerBytes";
import libcrypto from "../src/cryptography/libcrypto";
import {
  openConfirmedMessageChannel,
  type ConfirmedMessageSuite,
} from "../src/cryptography/confirmedMessageChannel";

export async function measureConfirmedMessages(wasmBinary: ArrayBuffer) {
  const module = await libcrypto({
    wasmBinary,
    wasmMemory: new WebAssembly.Memory({ initial: 32, maximum: 16384 }),
  });
  messageKemWorkerBytes.set(module, wasmBinary);
  const digest = (n: number) => new Uint8Array(64).fill(n);
  const measurements = [];
  for (const suite of [
    "mlkem1024-hqc5-v510-v1",
  ] satisfies ConfirmedMessageSuite[]) {
    const policy = {
      roomAnchor: digest(1),
      epoch: 1n,
      policyDigest: digest(2),
      suite,
    };
    const a = await openConfirmedMessageChannel(module, digest(3), true, {
      ...policy,
      localMember: digest(4),
      remoteMember: digest(5),
    });
    const b = await openConfirmedMessageChannel(module, digest(3), false, {
      ...policy,
      localMember: digest(5),
      remoteMember: digest(4),
    });
    const timerDelays: number[] = [];
    let last = performance.now();
    const timer = setInterval(() => {
      const now = performance.now();
      timerDelays.push(now - last);
      last = now;
    }, 16);
    const samples: number[] = [];
    const phases: Array<number[]> = [[], [], [], []];
    let controlBytes = 0;
    for (let i = 0; i < 17; i++) {
      const times = [performance.now()];
      const offer = await b.prepare();
      times.push(performance.now());
      const advance = await a.acceptControl(offer);
      times.push(performance.now());
      const confirm = await b.acceptControl(advance!);
      times.push(performance.now());
      await a.acceptControl(confirm!);
      times.push(performance.now());
      controlBytes =
        offer.byteLength + advance!.byteLength + confirm!.byteLength;
      const sent = await a.seal(digest(i + 1), digest(i + 10));
      const received = await b.open(sent);
      if (received.messageId[0] !== i + 1 || received.plaintext[0] !== i + 10)
        throw Error("message delivery mismatch");
      if (i) {
        samples.push(times[4] - times[0]);
        for (let stage = 0; stage < 4; stage++)
          phases[stage].push(times[stage + 1] - times[stage]);
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 17));
    clearInterval(timer);
    const percentile = (ns: number[], p: number) =>
      Number(
        [...ns].sort((a, b) => a - b)[Math.ceil(p * ns.length) - 1].toFixed(2),
      );
    measurements.push({
      suite,
      samples: samples.length,
      maximumIntervalMs: Number(Math.max(...timerDelays).toFixed(2)),
      timerSamples: timerDelays.length,
      medianMs: percentile(samples, 0.5),
      p95Ms: percentile(samples, 0.95),
      medianPhaseMs: phases.map((ns) => percentile(ns, 0.5)),
      controlBytes,
      per17FileChunksControlBytes: 17 * controlBytes,
    });
    await a.destroy();
    await b.destroy();
  }
  return measurements;
}
