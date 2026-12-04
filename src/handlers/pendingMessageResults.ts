import type { SendMessageResult } from "./handleSendMessage";

const results = new EventTarget();

/** Observe completed retry attempts in this SDK instance. Only a recipient with
 * status "delivered" acknowledged delivery. Removing an outbox row emits nothing. */
export function observePendingMessageResults(
  roomId: string,
  receive: (result: SendMessageResult) => void,
  signal: AbortSignal,
): void {
  if (signal.aborted) return;
  results.addEventListener(
    roomId,
    (event) => {
      try {
        receive((event as CustomEvent<SendMessageResult>).detail);
      } catch {
        /* Observing a result must not affect its delivery. */
      }
    },
    { signal },
  );
}

export function reportPendingMessageResult(
  roomId: string,
  result: SendMessageResult,
): void {
  results.dispatchEvent(new CustomEvent(roomId, { detail: result }));
}
