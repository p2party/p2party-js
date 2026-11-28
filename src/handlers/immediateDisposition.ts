import type { IRTCDataChannel } from "../api/webrtc/interfaces";

/**
 * The opener promises that a close may pause a transfer; the receiver's
 * capability echo confirms it. A `raw` channel carries neither the echo nor a
 * CANCEL. On no channel is a bare close a cancel: only an authenticated CANCEL
 * is (`isAuthenticatedPeerCancel`).
 */
export const IMMEDIATE_RESUME_PROTOCOL = "p2party-resume-v1";
export const FRAME_TYPE_IMMEDIATE_DISPOSITION = 6;
const ROOT_BYTES = 64;
const FRAME_BYTES = 2 + ROOT_BYTES;
const CAPABILITY = 0;
const CANCEL = 1;

interface Binding {
  root: Uint8Array;
  authenticated: () => boolean;
  peerSupportsPause: boolean;
  cancelledByPeer: boolean;
  cancelSent: boolean;
  /** Woken when the receiver's capability echo arrives. */
  echoWaiters: Set<() => void>;
}
const bindings = new WeakMap<IRTCDataChannel, Binding>();

export const bindImmediateDisposition = (
  channel: IRTCDataChannel,
  root: Uint8Array,
  incoming: boolean,
  authenticated: () => boolean,
): void => {
  if (
    channel.protocol !== IMMEDIATE_RESUME_PROTOCOL ||
    root.length !== ROOT_BYTES
  )
    return;
  bindings.set(channel, {
    root: root.slice(),
    authenticated,
    peerSupportsPause: incoming,
    cancelledByPeer: false,
    cancelSent: false,
    echoWaiters: new Set(),
  });
};

/**
 * Wait, on the sending end of a message channel, for the receiver's
 * capability echo, at most `timeoutMs`. The receiver sends the echo only after
 * it has replayed its have-set for the channel's root (handleOpenChannel), so
 * once the echo is in, every chunk the receiver held is acknowledged and a
 * resumed pass sends only what is missing, inside its receipt window. True when
 * the echo arrived; false at the timeout, or at once on a channel that carries
 * no echo (a raw channel, or one this side opened without the resume protocol).
 */
export const waitForImmediateResumeEcho = async (
  channel: IRTCDataChannel,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<boolean> => {
  const binding = bindings.get(channel);
  if (!binding) return false;
  if (binding.peerSupportsPause) return true;
  return await new Promise<boolean>((resolve) => {
    const finish = (echoed: boolean) => {
      clearTimeout(timer);
      binding.echoWaiters.delete(wake);
      signal?.removeEventListener("abort", stop);
      resolve(echoed);
    };
    const wake = () => finish(true);
    const stop = () => finish(false);
    const timer = setTimeout(stop, timeoutMs);
    binding.echoWaiters.add(wake);
    signal?.addEventListener("abort", stop, { once: true });
  });
};

export const peerSupportsImmediateResume = (
  channel?: IRTCDataChannel,
): boolean =>
  channel !== undefined && bindings.get(channel)?.peerSupportsPause === true;

export const hasImmediateRemoteCancel = (channel?: IRTCDataChannel): boolean =>
  channel !== undefined && bindings.get(channel)?.cancelledByPeer === true;

const frame = (kind: number, root: Uint8Array): ArrayBuffer => {
  const bytes = new Uint8Array(FRAME_BYTES);
  bytes[0] = FRAME_TYPE_IMMEDIATE_DISPOSITION;
  bytes[1] = kind;
  bytes.set(root, 2);
  return bytes.buffer;
};

/** Echo only on marked incoming message channels, after the DTLS-bound identity gate opens. */
export const sendImmediateResumeCapability = (
  channel: IRTCDataChannel,
): void => {
  const binding = bindings.get(channel);
  if (
    binding &&
    peerSupportsImmediateResume(channel) &&
    binding.authenticated() &&
    channel.readyState === "open"
  )
    channel.send(frame(CAPABILITY, binding.root));
};

/**
 * No signaling relay carries this control: the authenticated concrete SCTP
 * channel and its fixed Merkle root are the scope. Unknown, stale, cross-root,
 * pre-authentication and malformed controls have no effect.
 */
export const acceptImmediateDisposition = (
  channel: IRTCDataChannel,
  bytes: Uint8Array,
): "capability" | "cancel" | undefined => {
  const binding = bindings.get(channel);
  if (
    !binding ||
    !binding.authenticated() ||
    bytes.length !== FRAME_BYTES ||
    bytes[0] !== FRAME_TYPE_IMMEDIATE_DISPOSITION
  )
    return;
  if (bytes[1] !== CAPABILITY && bytes[1] !== CANCEL) return;
  for (let i = 0; i < ROOT_BYTES; i++)
    if (bytes[i + 2] !== binding.root[i]) return;
  if (bytes[1] === CAPABILITY) {
    binding.peerSupportsPause = true;
    for (const wake of [...binding.echoWaiters]) wake();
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
    channel.send(frame(CANCEL, binding.root));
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
