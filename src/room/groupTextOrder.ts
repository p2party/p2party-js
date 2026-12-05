/**
 * Show each sender's group texts in the order it signed them.
 *
 * A sender keeps a window of texts in flight to each recipient, so a retry or
 * a re-seal can deliver a later text before an earlier one. A signed text
 * names the sequence of the sender's previous text (`after`) while that one
 * was still in flight to someone and addressed to every recipient of this
 * one; otherwise "0". A text whose predecessor this tab has not shown yet
 * waits for it. While the predecessor is being shown, it waits as long as
 * that takes. A predecessor that has not arrived (or failed to show) holds
 * it for at most `holdMs`: one that never comes, lost with the sender's
 * unsaved outbox, delays it once and no longer.
 */

export const TEXT_HOLD_MS = 3000;

type Waiter = { release: () => void; timer?: ReturnType<typeof setTimeout> };
type Sender = {
  last?: bigint;
  // Texts that arrived and are on their way to being shown.
  arrived: Set<string>;
  waiting: Map<string, Set<Waiter>>;
};

export class TextOrder {
  private readonly senders = new Map<string, Sender>();
  constructor(private readonly holdMs = TEXT_HOLD_MS) {}
  private sender(from: string) {
    let s = this.senders.get(from);
    if (!s)
      this.senders.set(from, (s = { arrived: new Set(), waiting: new Map() }));
    return s;
  }
  private hold(w: Waiter) {
    clearTimeout(w.timer);
    w.timer = setTimeout(w.release, this.holdMs);
  }
  /** Whether nothing needs to be waited for before a text that follows
   * `after`. */
  passed(from: string, after: string) {
    const last = this.senders.get(from)?.last;
    return after === "0" || (last !== undefined && BigInt(after) <= last);
  }
  /** Resolves once the text this one follows has been shown, at once when
   * it was, or after the hold. Rejects only when `signal` aborts. */
  wait(from: string, after: string, signal?: AbortSignal): Promise<void> {
    if (this.passed(from, after)) return Promise.resolve();
    if (signal?.aborted) return Promise.reject(signal.reason);
    const s = this.sender(from);
    return new Promise<void>((resolve, reject) => {
      const waiters = s.waiting.get(after) ?? new Set<Waiter>();
      s.waiting.set(after, waiters);
      const finish = () => {
        clearTimeout(w.timer);
        signal?.removeEventListener("abort", abort);
        waiters.delete(w);
        if (!waiters.size && s.waiting.get(after) === waiters)
          s.waiting.delete(after);
      };
      const w: Waiter = {
        release: () => {
          finish();
          resolve();
        },
      };
      const abort = () => {
        finish();
        reject(signal!.reason);
      };
      signal?.addEventListener("abort", abort, { once: true });
      waiters.add(w);
      if (!s.arrived.has(after)) this.hold(w);
    });
  }
  /** The text with sequence `n` arrived: texts after it wait without a
   * deadline until it is shown or abandoned. */
  arrived(from: string, n: string) {
    const s = this.sender(from);
    s.arrived.add(n);
    for (const w of s.waiting.get(n) ?? []) clearTimeout(w.timer);
  }
  /** Showing the text failed; it may come again. Texts after it go back to
   * a bounded hold. */
  abandoned(from: string, n: string) {
    const s = this.sender(from);
    s.arrived.delete(n);
    for (const w of s.waiting.get(n) ?? []) this.hold(w);
  }
  /** The text with sequence `n` was shown (or already had been). */
  shown(from: string, n: string) {
    const s = this.sender(from),
      seq = BigInt(n);
    s.arrived.delete(n);
    if (s.last === undefined || seq > s.last) s.last = seq;
    for (const w of [...(s.waiting.get(n) ?? [])]) w.release();
  }
}
