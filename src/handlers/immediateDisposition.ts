import type { IRTCDataChannel } from "../api/webrtc/interfaces";

/**
 * The opener promises that a close may pause a transfer; the receiver's
 * capability echo confirms it. A `raw` channel carries neither the echo nor a
 * CANCEL. On no channel is a bare close a cancel: only an authenticated CANCEL
 * is (`isAuthenticatedPeerCancel`).
 */
export const IMMEDIATE_RESUME_PROTOCOL = "p2party-resume-v2";
export const FRAME_TYPE_IMMEDIATE_DISPOSITION = 6;
const ROOT_BYTES = 64;
/** type ‖ kind ‖ root: a CANCEL. */
const CANCEL_FRAME_BYTES = 2 + ROOT_BYTES;
/**
 * type ‖ kind ‖ root ‖ replayed: the capability echo. `replayed` (u32, big
 * endian) is how many receipt frames the receiver's have-set replay put on the
 * channel before the echo (replayHaveSet).
 */
const CAPABILITY_FRAME_BYTES = CANCEL_FRAME_BYTES + 4;
const CAPABILITY = 0;
const CANCEL = 1;

/**
 * What the channel's receipt queue has taken and handled
 * (handleMessageQueueing's ReceiptProcessingQueue).
 */
export interface ImmediateReceiptCounts {
  readonly received: number;
  readonly settled: number;
  onProgress?: () => void;
}

interface Binding {
  root: Uint8Array;
  authenticated: () => boolean;
  incoming: boolean;
  peerSupportsPause: boolean;
  cancelledByPeer: boolean;
  cancelSent: boolean;
  /** The sending end: the receiver's echo has arrived. */
  echoed: boolean;
  /** The receipt frames the receiver replayed before its echo. */
  replayed: number;
  /** The sending end's receipt queue for the channel. */
  receipts?: ImmediateReceiptCounts;
  /** Cells the sending end has sent on the channel; each draws one receipt. */
  sent: number;
  /** Cells written off as lost (forgiveUndrainedImmediateFrames). */
  forgiven: number;
  /** Woken on the echo and on every receipt taken or handled. */
  waiters: Set<() => void>;
}
const bindings = new WeakMap<IRTCDataChannel, Binding>();

const wakeAll = (binding: Binding): void => {
  for (const wake of [...binding.waiters]) wake();
};

export const bindImmediateDisposition = (
  channel: IRTCDataChannel,
  root: Uint8Array,
  incoming: boolean,
  authenticated: () => boolean,
  receipts?: ImmediateReceiptCounts,
): void => {
  if (
    channel.protocol !== IMMEDIATE_RESUME_PROTOCOL ||
    root.length !== ROOT_BYTES
  )
    return;
  const binding: Binding = {
    root: root.slice(),
    authenticated,
    incoming,
    peerSupportsPause: incoming,
    cancelledByPeer: false,
    cancelSent: false,
    echoed: false,
    replayed: 0,
    receipts,
    sent: 0,
    forgiven: 0,
    waiters: new Set(),
  };
  bindings.set(channel, binding);
  if (receipts) receipts.onProgress = () => wakeAll(binding);
};

/** The receipts of the channel's drained cells, as far as the sender can tell. */
const drainedReceipts = (binding: Binding): number =>
  // Until the echo says how many receipts were replayed, any receipt may be
  // a replayed one, so none counts as a drained cell.
  binding.echoed
    ? Math.max(0, (binding.receipts?.received ?? 0) - binding.replayed)
    : 0;

/**
 * On the sending end of a message channel, an upper bound on the cells it
 * has sent that the receiver has not yet drained from its receive queue.
 * The receiver answers every cell it drains with exactly one receipt
 * (sendReceiveFrameReceipt), and before its echo it sends `replayed` receipts
 * of its own; so of the receipts the sender has taken, all but `replayed`
 * answer drained cells, whatever order they arrived in. Before the echo none
 * is counted. Cells written off by forgiveUndrainedImmediateFrames are not
 * counted either. The receiver sends receipts beyond those only once it holds
 * every chunk (the terminal receipt, and the last chunk's receipt again while
 * it verifies the file), when nothing is left to send. Undefined where the
 * channel cannot tell: no resume protocol, or the receiving end.
 */
export const undrainedImmediateFrames = (
  channel: IRTCDataChannel,
): number | undefined => {
  const binding = bindings.get(channel);
  if (!binding || binding.incoming) return undefined;
  return Math.max(
    0,
    binding.sent - binding.forgiven - drainedReceipts(binding),
  );
};

/** The sending end sent one cell on the channel. */
export const noteImmediateFrameSent = (channel: IRTCDataChannel): void => {
  const binding = bindings.get(channel);
  if (binding && !binding.incoming) binding.sent += 1;
};

/**
 * Write off every cell counted as undrained: the receiver answered none of
 * them for a whole stall interval (sendChunks). If some of them are drained
 * later, their receipts make the count that much lower than the truth.
 */
export const forgiveUndrainedImmediateFrames = (
  channel: IRTCDataChannel,
): void => {
  const binding = bindings.get(channel);
  if (binding && !binding.incoming)
    binding.forgiven = binding.sent - drainedReceipts(binding);
};

/** Wake `wake` on the echo and on every receipt; returns the unsubscribe. */
export const subscribeImmediateReceipts = (
  channel: IRTCDataChannel,
  wake: () => void,
): (() => void) => {
  const binding = bindings.get(channel);
  if (!binding) return () => undefined;
  binding.waiters.add(wake);
  return () => {
    binding.waiters.delete(wake);
  };
};

/**
 * Wait, on the sending end of a message channel, until the receiver's
 * capability echo has arrived and every receipt it replayed has been handled:
 * the receipt queue has taken at least as many receipts as the echo says were
 * replayed, and has handled every receipt it took. At most `timeoutMs`.
 *
 * Only for a channel this end has sent nothing on yet (a resume's first pass,
 * or the channel of a resume onto a replacement connection): then every
 * receipt the channel carries before the first cell is a replayed one. Neither
 * the order in which the echo and the replayed receipts arrive (the channel is
 * unordered) nor the time the receipt handler takes to match them matters.
 *
 * True when that holds, and then every chunk the receiver held is acknowledged
 * as far as its receipts let the sender match them. False at the bound, on
 * abort, or at once on a channel that carries no echo (a raw channel, or one
 * this side opened without the resume protocol).
 */
export const waitForImmediateResumeEcho = async (
  channel: IRTCDataChannel,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<boolean> => {
  const binding = bindings.get(channel);
  if (!binding) return false;
  if (binding.incoming) return true;
  const replayHandled = (): boolean => {
    const received = binding.receipts?.received ?? 0;
    const settled = binding.receipts?.settled ?? 0;
    return (
      binding.echoed && received >= binding.replayed && settled === received
    );
  };
  if (replayHandled()) return true;
  return await new Promise<boolean>((resolve) => {
    const finish = (done: boolean) => {
      clearTimeout(timer);
      binding.waiters.delete(check);
      signal?.removeEventListener("abort", stop);
      resolve(done);
    };
    const check = () => {
      if (replayHandled()) finish(true);
    };
    const stop = () => finish(false);
    const timer = setTimeout(stop, timeoutMs);
    binding.waiters.add(check);
    signal?.addEventListener("abort", stop, { once: true });
  });
};

export const peerSupportsImmediateResume = (
  channel?: IRTCDataChannel,
): boolean =>
  channel !== undefined && bindings.get(channel)?.peerSupportsPause === true;

export const hasImmediateRemoteCancel = (channel?: IRTCDataChannel): boolean =>
  channel !== undefined && bindings.get(channel)?.cancelledByPeer === true;

const cancelFrame = (root: Uint8Array): ArrayBuffer => {
  const bytes = new Uint8Array(CANCEL_FRAME_BYTES);
  bytes[0] = FRAME_TYPE_IMMEDIATE_DISPOSITION;
  bytes[1] = CANCEL;
  bytes.set(root, 2);
  return bytes.buffer;
};

const capabilityFrame = (root: Uint8Array, replayed: number): ArrayBuffer => {
  const bytes = new Uint8Array(CAPABILITY_FRAME_BYTES);
  bytes[0] = FRAME_TYPE_IMMEDIATE_DISPOSITION;
  bytes[1] = CAPABILITY;
  bytes.set(root, 2);
  new DataView(bytes.buffer).setUint32(CANCEL_FRAME_BYTES, replayed);
  return bytes.buffer;
};

/**
 * Echo only on marked incoming message channels, after the DTLS-bound
 * identity gate opens and after the have-set replay: `replayed` is how many
 * receipt frames the replay put on this channel (replayHaveSet).
 */
export const sendImmediateResumeCapability = (
  channel: IRTCDataChannel,
  replayed: number,
): void => {
  const binding = bindings.get(channel);
  if (
    binding &&
    peerSupportsImmediateResume(channel) &&
    binding.authenticated() &&
    channel.readyState === "open" &&
    Number.isSafeInteger(replayed) &&
    replayed >= 0 &&
    replayed <= 0xffff_ffff
  )
    channel.send(capabilityFrame(binding.root, replayed));
};

/**
 * No signaling relay carries this control: the authenticated concrete SCTP
 * channel and its fixed Merkle root are the scope. Unknown, stale, cross-root,
 * pre-authentication and malformed controls have no effect, and so has an
 * echo after the first.
 */
export const acceptImmediateDisposition = (
  channel: IRTCDataChannel,
  bytes: Uint8Array,
): "capability" | "cancel" | undefined => {
  const binding = bindings.get(channel);
  if (
    !binding ||
    !binding.authenticated() ||
    bytes[0] !== FRAME_TYPE_IMMEDIATE_DISPOSITION
  )
    return;
  const kind = bytes[1];
  if (
    !(kind === CAPABILITY && bytes.length === CAPABILITY_FRAME_BYTES) &&
    !(kind === CANCEL && bytes.length === CANCEL_FRAME_BYTES)
  )
    return;
  for (let i = 0; i < ROOT_BYTES; i++)
    if (bytes[i + 2] !== binding.root[i]) return;
  if (kind === CAPABILITY) {
    if (binding.echoed) return;
    binding.peerSupportsPause = true;
    binding.echoed = true;
    binding.replayed = new DataView(
      bytes.buffer,
      bytes.byteOffset,
      bytes.byteLength,
    ).getUint32(CANCEL_FRAME_BYTES);
    wakeAll(binding);
    return "capability";
  }
  if (binding.cancelledByPeer) return;
  binding.cancelledByPeer = true;
  return "cancel";
};

/** Queue explicit user cancellation before terminal close; an interrupted attempt sends no CANCEL. */
export const sendImmediateCancel = async (
  channel: IRTCDataChannel,
): Promise<void> => {
  const binding = bindings.get(channel);
  if (
    !binding ||
    binding.cancelSent ||
    !binding.authenticated() ||
    channel.readyState !== "open"
  )
    return;
  binding.cancelSent = true;
  try {
    channel.send(cancelFrame(binding.root));
  } catch {
    // The channel can fail between readyState and send. Local cancellation
    // must still discard its pending state and release transport resources.
    return;
  }
  // Closing immediately can discard this control along with queued chunks.
  // Existing terminal cleanup owns the close; this wait only drains its frame.
  const deadline = Date.now() + 5000;
  while (
    channel.readyState === "open" &&
    channel.bufferedAmount > 0 &&
    Date.now() < deadline
  )
    await new Promise<void>((resolve) => setTimeout(resolve, 25));
};
