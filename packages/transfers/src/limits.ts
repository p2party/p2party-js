/** Shared pacing across all requests of a volunteer. Rates are bytes per second. */
export class ByteRate {
  private next = 0;
  constructor(readonly bytesPerSecond: number) {
    if (!Number.isSafeInteger(bytesPerSecond) || bytesPerSecond <= 0)
      throw Error("Set a positive bandwidth limit");
  }
  async take(bytes: number, signal?: AbortSignal) {
    signal?.throwIfAborted();
    const now = performance.now(),
      start = Math.max(this.next, now);
    this.next = start + (1000 * bytes) / this.bytesPerSecond;
    if (start > now)
      await new Promise<void>((resolve, reject) => {
        const abort = () => {
          clearTimeout(timer);
          reject(signal?.reason);
        };
        const timer = setTimeout(() => {
          signal?.removeEventListener("abort", abort);
          resolve();
        }, start - now);
        signal?.addEventListener("abort", abort, { once: true });
      });
  }
}
/** Bound work across stripes and all piece sources, including RTC and HTTP. */
export function pieceQueue(slots = 3, bytesPerSecond?: number) {
  if (!Number.isSafeInteger(slots) || slots < 1 || slots > 32)
    throw Error("Set 1 to 32 concurrent pieces");
  const rate =
    bytesPerSecond === undefined ? undefined : new ByteRate(bytesPerSecond);
  const waiting: (() => void)[] = [];
  let active = 0;
  return async function run<T>(
    bytes: number,
    signal: AbortSignal | undefined,
    action: () => Promise<T>,
  ): Promise<T> {
    signal?.throwIfAborted();
    if (active === slots)
      await new Promise<void>((resolve) => waiting.push(resolve));
    else active++;
    try {
      signal?.throwIfAborted();
      await rate?.take(bytes, signal);
      return await action();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else active--;
    }
  };
}
