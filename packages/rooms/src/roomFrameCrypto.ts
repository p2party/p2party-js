import { bytesEqual, joinBytes, sha512 } from "@p2party/crypto";
import { GROUP_ENVELOPE_CAPSULE_BYTES } from "./groupEnvelopeApi";
import type { GroupEnvelopeSession } from "./groupEnvelopeSession";
export type CallEnvelopes = () =>
  Promise<Pick<GroupEnvelopeSession, "openKey" | "sealFor">> | undefined;
type Wrapped = { envelope: string; capsule: string; body: string };
/** A fresh 256-bit frame key per recipient, direction and capture. The existing room
 * suite wraps it once. Each worker receives only a nonextractable, single-use-direction key. */
export async function makeFrameKey(
  session: CallEnvelopes,
  peer: string,
  signal: AbortSignal,
  binding: string,
) {
  const box = await (await session())?.sealFor(peer, signal);
  if (!box) throw Error("No room media prekey available.");
  const raw = crypto.getRandomValues(new Uint8Array(32));
  try {
    signal.throwIfAborted();
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [
      "encrypt",
    ]);
    const context = await sha512(new TextEncoder().encode(binding));
    const payload = joinBytes(context, raw);
    let body;
    try {
      body = await box.key.seal(0, payload);
    } finally {
      payload.fill(0);
    }
    return {
      key,
      wrapped: {
        envelope: box.envelope,
        capsule: box.capsule.toBase64(),
        body: body.toBase64(),
      },
    };
  } finally {
    raw.fill(0);
    box.key.wipe();
  }
}
export async function readFrameKey(
  session: CallEnvelopes,
  peer: string,
  wrapped: unknown,
  binding: string,
) {
  const w = wrapped as Partial<Wrapped> | null;
  if (
    typeof w?.envelope !== "string" ||
    !/^[0-9a-f]{128}$/.test(w.envelope) ||
    typeof w.body !== "string" ||
    w.body.length !== 152 ||
    typeof w.capsule !== "string" ||
    w.capsule.length !== 4 * Math.ceil(GROUP_ENVELOPE_CAPSULE_BYTES / 3)
  )
    throw Error("Invalid media envelope.");
  const box = await (
    await session()
  )?.openKey(peer, w.envelope, Uint8Array.fromBase64(w.capsule));
  if (!box || box === "unknown") throw Error("Unknown room media key.");
  const raw = await box.open(0, Uint8Array.fromBase64(w.body));
  try {
    if (
      raw.length !== 96 ||
      !bytesEqual(
        raw.subarray(0, 64),
        await sha512(new TextEncoder().encode(binding)),
      )
    )
      throw Error("Invalid media key context.");
    return await crypto.subtle.importKey(
      "raw",
      Uint8Array.from(raw.subarray(64)),
      "AES-GCM",
      false,
      ["decrypt"],
    );
  } finally {
    raw.fill(0);
  }
}

// The room package is usable as a single browser module, including from an import map.
// No worker or key is fetched from a service. Each direction has its own unique key.
export const workerSource = `
const keys = new Map();
for (const direction of ["send", "receive"]) {
  let resolve;
  const ready = new Promise(r => resolve = r);
  keys.set(direction, {ready, resolve});
}
self.onmessage = ({ data }) => keys.get(data.direction).resolve(data.key);
self.onrtctransform = ({ transformer }) => {
  const sending = transformer.options.direction === "send";
  const ready = keys.get(transformer.options.direction).ready;
  let next = 0, highest = -1;
  const recent = new Set();
  transformer.readable.pipeThrough(new TransformStream({
    async transform(frame, output) {
      const key = await ready;
      const data = new Uint8Array(frame.data);
      const iv = new Uint8Array(12);
      const nonce = new DataView(iv.buffer);
      if (sending) {
        if (next > 0xffffffff) throw Error("Media key exhausted");
        nonce.setUint32(8, next++);
        const body = new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},key,data));
        const packet = new Uint8Array(4 + body.length);
        packet.set(iv.subarray(8)); packet.set(body,4);
        frame.data = packet.buffer;
      } else {
        if (data.length < 20) return;
        const index = new DataView(data.buffer,data.byteOffset).getUint32(0);
        if (index <= highest - 128 || recent.has(index)) return;
        nonce.setUint32(8,index);
        try { frame.data = await crypto.subtle.decrypt({name:"AES-GCM",iv},key,data.subarray(4)); }
        catch { return; }
        highest = Math.max(highest,index); recent.add(index);
        for (const i of recent) if (i <= highest - 128) recent.delete(i);
      }
      output.enqueue(frame);
    }
  })).pipeTo(transformer.writable).catch(() => self.postMessage("failed"));
};
`;
export class RoomFrameCrypto {
  private readonly url = URL.createObjectURL(
    new Blob([workerSource], { type: "text/javascript" }),
  );
  private readonly worker: Worker;
  private bound?: RTCRtpTransceiver;
  constructor(failed: () => void) {
    try {
      this.worker = new Worker(this.url);
    } catch (error) {
      URL.revokeObjectURL(this.url);
      throw error;
    }
    this.worker.onerror = failed;
    this.worker.onmessage = failed;
  }
  bind(transceiver: RTCRtpTransceiver) {
    if (this.bound === transceiver) return;
    if (this.bound) throw Error("This room frame key already has a sender.");
    this.bound = transceiver;
    transceiver.sender.transform = new RTCRtpScriptTransform(this.worker, {
      direction: "send",
    });
    transceiver.receiver.transform = new RTCRtpScriptTransform(this.worker, {
      direction: "receive",
    });
  }
  set(direction: "send" | "receive", key: CryptoKey) {
    this.worker.postMessage({ direction, key });
  }
  close() {
    this.worker.terminate();
    URL.revokeObjectURL(this.url);
  }
}
